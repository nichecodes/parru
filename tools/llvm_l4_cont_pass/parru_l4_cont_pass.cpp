// Parru L4-OS Cooperative Continuation, setjmp/longjmp & Itanium C++ EH Pass
// (LLVM 24 New Pass Manager Plugin).
//
// Lowers:
//   1. Itanium C++ invoke / landingpad / resume -> call + __parru_cont_mode check
//   2. C setjmp / longjmp -> frame-id check + cooperative unwind
//   3. Full downward suspend / rewind continuations via per-continuation
//      L4-OS arena-backed shadow stacks (zero Wasmtime wasm_exceptions,
//      zero WasmGC, zero Binaryen, zero Emscripten, zero POSIX).
//
// Compile with: tools/build_l4_cont_pass.py
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Attributes.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Dominators.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/PassManager.h"
#include "llvm/IR/Verifier.h"
#include "llvm/Passes/PassBuilder.h"
#include "llvm/Plugins/PassPlugin.h"
#include "llvm/Support/ErrorHandling.h"
#include "llvm/Support/raw_ostream.h"
#include "llvm/Transforms/Utils/BasicBlockUtils.h"
#include "llvm/Transforms/Utils/Local.h"

#include <cstdlib>
#include <string>
#include <vector>

using namespace llvm;

namespace {

static bool isEhOnlyMode() {
    const char *e = std::getenv("PARRU_PASS_EH_ONLY");
    return e != nullptr && e[0] == '1';
}

constexpr int32_t kModeNormal = 0;
constexpr int32_t kModeUnwindCppExn = 1;
constexpr int32_t kModeUnwindLongjmp = 2;
constexpr int32_t kModeSuspending = 3;
constexpr int32_t kModeRewinding = 4;

static bool isRuntimeHelperName(StringRef name) {
    if (name.starts_with("parru_l4_cont_") ||
        name.starts_with("parru_l4_eh_") ||
        name.starts_with("parru_l4_setjmp_") ||
        name.starts_with("parru_l4_longjmp") ||
        name.starts_with("parru_l4_rtti_") ||
        name.starts_with("parru_l4_arena_") ||
        name.starts_with("parru_l4_terminate") ||
        name.starts_with("parru_l4_set_terminate") ||
        name.starts_with("parru_l4_get_terminate") ||
        name.starts_with("__parru_eh_") ||
        name.starts_with("__cxa_") ||
        name.starts_with("parru_heap_") ||
        name.starts_with("parru_rtti_") ||
        name == "setjmp" ||
        name == "_setjmp" ||
        name == "longjmp" ||
        name == "_longjmp" ||
        name == "abort" ||
        name == "malloc" ||
        name == "calloc" ||
        name == "realloc" ||
        name == "free" ||
        name == "aligned_alloc" ||
        name == "memcpy" ||
        name == "memmove" ||
        name == "memset" ||
        name == "memcmp" ||
        name == "strcmp" ||
        name == "strncmp" ||
        name == "strlen" ||
        name == "strchr" ||
        name == "strstr" ||
        name == "strcpy" ||
        name == "strncpy") {
        return true;
    }
    return false;
}

static bool isControlTransferRuntimeCall(StringRef name) {
    return name == "__cxa_throw" ||
           name == "__cxa_rethrow" ||
           name == "__cxa_rethrow_primary_exception" ||
           name == "__cxa_bad_cast" ||
           name == "__cxa_bad_typeid" ||
           name == "__cxa_call_unexpected" ||
           name == "longjmp" ||
           name == "_longjmp" ||
           name == "parru_l4_longjmp" ||
           name == "parru_l4_cont_suspend" ||
           name == "parru_l4_cont_switch" ||
           name == "parru_l4_cont_throw_into" ||
           name == "parru_l4_cont_resume";
}

static bool isSuspendRuntimeCall(StringRef name) {
    return name == "parru_l4_cont_suspend" ||
           name == "parru_l4_cont_switch" ||
           name == "parru_l4_cont_throw_into" ||
           name == "parru_l4_cont_resume";
}

static bool isSetjmpCallName(StringRef name) {
    return name == "setjmp" || name == "_setjmp" || name == "__sigsetjmp";
}

static bool isLeafNonSuspendCall(const CallBase *CB) {
    if (CB->isInlineAsm()) return true;
    const Function *Callee = CB->getCalledFunction();
    if (!Callee) return false; // indirect call may throw or suspend
    if (Callee->isIntrinsic()) return true;
    StringRef Name = Callee->getName();
    if (isControlTransferRuntimeCall(Name)) return false;
    if (isSetjmpCallName(Name)) return false;
    if (isRuntimeHelperName(Name)) return true;
    if (Callee->hasFnAttribute("parru.no_suspend")) return true;
    if (Name.starts_with("__parru_l4_no_suspend_")) return true;
    // Do not blindly skip general external nounwind functions unless marked safe,
    // because C functions compiled separately may call longjmp or suspend.
    if (Callee->doesNotThrow() && Callee->isSpeculatable()) return true;
    if (Callee->doesNotThrow() && (Callee->onlyReadsMemory() || Callee->doesNotAccessMemory())) {
        if (!Callee->isDeclaration()) return false;
        return true;
    }
    return false;
}

static Value *zeroValueForType(Type *Ty) {
    if (Ty->isVoidTy()) return nullptr;
    return Constant::getNullValue(Ty);
}

struct RuntimeDecls {
    Module &M;
    LLVMContext &Ctx;
    Type *I32Ty;
    Type *I64Ty;
    Type *VoidTy;
    Type *PtrTy;
    GlobalVariable *ContModeGlobal = nullptr;
    FunctionCallee EhCurrentObj;
    FunctionCallee EhSetUnwind;
    FunctionCallee EhMatchClause;
    FunctionCallee ContPush;
    FunctionCallee ContPop;
    FunctionCallee ContPushU32;
    FunctionCallee ContPopU32;
    FunctionCallee SetjmpNextId;
    FunctionCallee SetjmpEnter;
    FunctionCallee SetjmpLeave;
    FunctionCallee SetjmpCheck;
    FunctionCallee LongjmpFn;

    explicit RuntimeDecls(Module &Mod)
        : M(Mod),
          Ctx(Mod.getContext()),
          I32Ty(Type::getInt32Ty(Ctx)),
          I64Ty(Type::getInt64Ty(Ctx)),
          VoidTy(Type::getVoidTy(Ctx)),
          PtrTy(PointerType::getUnqual(Ctx)) {
        ContModeGlobal = M.getGlobalVariable("__parru_cont_mode", true);
        if (!ContModeGlobal) {
            ContModeGlobal = new GlobalVariable(
                M, I32Ty, /*isConstant=*/false, GlobalValue::ExternalLinkage,
                nullptr, "__parru_cont_mode");
        }
        EhCurrentObj = M.getOrInsertFunction("__parru_eh_current_obj", PtrTy);
        EhSetUnwind = M.getOrInsertFunction("__parru_eh_set_unwind", VoidTy, PtrTy);
        EhMatchClause = M.getOrInsertFunction(
            "__parru_eh_match_clause", I32Ty, PtrTy, PtrTy, PtrTy);
        ContPush = M.getOrInsertFunction("parru_l4_cont_push", I32Ty, PtrTy, I64Ty);
        ContPop = M.getOrInsertFunction("parru_l4_cont_pop", I32Ty, PtrTy, I64Ty);
        ContPushU32 = M.getOrInsertFunction("parru_l4_cont_push_u32", I32Ty, I32Ty);
        ContPopU32 = M.getOrInsertFunction("parru_l4_cont_pop_u32", I32Ty);
        SetjmpNextId = M.getOrInsertFunction("parru_l4_setjmp_next_id", I64Ty);
        SetjmpEnter = M.getOrInsertFunction("parru_l4_setjmp_enter", I32Ty, PtrTy, I64Ty);
        SetjmpLeave = M.getOrInsertFunction("parru_l4_setjmp_leave", VoidTy, I64Ty);
        SetjmpCheck = M.getOrInsertFunction("parru_l4_setjmp_check", I32Ty, I64Ty, PtrTy);
        LongjmpFn = M.getOrInsertFunction("parru_l4_longjmp", VoidTy, PtrTy, I32Ty);
    }
};

struct SetjmpSite {
    AllocaInst *IdSlot = nullptr;
    AllocaInst *ResultSlot = nullptr;
    BasicBlock *ResumeBB = nullptr;
    Instruction *CallInsertPoint = nullptr;
};

struct SuspendSite {
    uint32_t SiteId = 0;
    CallInst *Call = nullptr;
    BasicBlock *CallBB = nullptr;
    BasicBlock *AfterBB = nullptr;
    BasicBlock *SuspendSaveBB = nullptr;
    BasicBlock *RewindEnterBB = nullptr;
    bool IsControlTransfer = false;
    bool IsSuspendCall = false;
};

static bool functionNeedsTransform(const Function &F) {
    if (F.isDeclaration() || F.empty()) return false;
    if (F.hasFnAttribute("parru.no_suspend") || F.hasFnAttribute("parru.no_cont")) return false;
    StringRef Name = F.getName();
    if (isRuntimeHelperName(Name)) return false;
    if (Name.starts_with("__cxx_global_var_init") || Name == "_GLOBAL__sub_I_") return false;
    if (F.hasPersonalityFn() && Name.starts_with("__clang_call_terminate")) return false;

    for (const BasicBlock &BB : F) {
        for (const Instruction &I : BB) {
            if (isa<InvokeInst>(&I) || isa<LandingPadInst>(&I) || isa<ResumeInst>(&I)) {
                return true;
            }
            if (const auto *CI = dyn_cast<CallInst>(&I)) {
                if (!isLeafNonSuspendCall(CI)) return true;
            }
        }
    }
    return false;
}

static void emitUnwindOrNormalReturn(IRBuilder<> &B, Function &F) {
    Type *RetTy = F.getReturnType();
    if (RetTy->isVoidTy()) {
        B.CreateRetVoid();
    } else {
        B.CreateRet(zeroValueForType(RetTy));
    }
}

static Instruction *firstNonAlloca(BasicBlock &Entry) {
    for (Instruction &I : Entry) {
        if (!isa<AllocaInst>(&I)) return &I;
    }
    return Entry.getTerminator();
}

static AllocaInst *createEntryAlloca(Function &F, Type *Ty, const Twine &Name) {
    BasicBlock &Entry = F.getEntryBlock();
    IRBuilder<> B(Entry.getFirstInsertionPt());
    return B.CreateAlloca(Ty, nullptr, Name);
}

// Keep ABI attributes (including sret, byval and integer extensions) intact.
// Ordinary call optimizations cannot assume a cooperative transfer never
// returns or unwinds, terminates normally, or skips synchronization.
static void allowCooperativeTransfer(CallBase &Call) {
    Call.removeFnAttr(Attribute::NoReturn);
    Call.removeFnAttr(Attribute::NoUnwind);
    Call.removeFnAttr(Attribute::WillReturn);
    Call.removeFnAttr(Attribute::NoSync);
}

static bool transformFunction(Function &F, RuntimeDecls &RT) {
    LLVMContext &Ctx = F.getContext();
    const DataLayout &DL = F.getParent()->getDataLayout();

    // Remove attributes that conflict with cooperative unwind / suspend.
    F.removeFnAttr(Attribute::NoUnwind);
    F.removeFnAttr(Attribute::NoReturn);
    F.removeFnAttr(Attribute::WillReturn);
    F.removeFnAttr(Attribute::NoSync);

    bool HasAnyInvoke = false;
    bool HasSetjmp = false;
    for (BasicBlock &BB : F) {
        for (Instruction &I : BB) {
            if (isa<InvokeInst>(&I) || isa<LandingPadInst>(&I) || isa<ResumeInst>(&I)) {
                HasAnyInvoke = true;
            }
            if (auto *CI = dyn_cast<CallInst>(&I)) {
                if (Function *C = CI->getCalledFunction()) {
                    if (isSetjmpCallName(C->getName())) HasSetjmp = true;
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Phase A: Normalize noreturn control-transfer calls and tail calls.
    // -------------------------------------------------------------------------
    SmallVector<CallInst *, 8> NoreturnFixed;
    for (BasicBlock &BB : F) {
        for (Instruction &I : BB) {
            auto *Call = dyn_cast<CallBase>(&I);
            if (!Call || isa<CallBrInst>(Call)) continue;
            auto *CI = dyn_cast<CallInst>(Call);
            if (CI) CI->setTailCallKind(CallInst::TCK_None);
            Function *Callee = Call->getCalledFunction();
            if (!Callee || !isControlTransferRuntimeCall(Callee->getName())) continue;
            // The separately compiled ISO C wrapper really is noreturn.
            // Redirect both calls and invokes before the latter are lowered.
            if (Callee->getName() == "longjmp" || Callee->getName() == "_longjmp") {
                if (Call->getFunctionType() != RT.LongjmpFn.getFunctionType())
                    report_fatal_error("unsupported Wasm64 longjmp signature");
                Call->setCalledFunction(RT.LongjmpFn);
            }
            allowCooperativeTransfer(*Call);
            if (CI) NoreturnFixed.push_back(CI);
        }
    }

    // Replace `unreachable` immediately after a stripped noreturn call with a
    // clean zero/void return (so unwind/suspend propagates cleanly up the stack).
    for (CallInst *CI : NoreturnFixed) {
        BasicBlock *BB = CI->getParent();
        if (isa<UnreachableInst>(BB->getTerminator()) &&
            CI->getNextNode() == BB->getTerminator()) {
            Instruction *Unreach = BB->getTerminator();
            IRBuilder<> B(Unreach);
            emitUnwindOrNormalReturn(B, F);
            Unreach->eraseFromParent();
        }
    }

    // -------------------------------------------------------------------------
    // Phase B: Replace setjmp calls with parru_l4_setjmp_enter + ID slot.
    // -------------------------------------------------------------------------
    SmallVector<SetjmpSite, 4> SetjmpSites;
    AllocaInst *LjValSlot = nullptr;
    if (HasSetjmp) {
        LjValSlot = createEntryAlloca(F, RT.I32Ty, "parru.lj.val");
        SmallVector<CallInst *, 4> SjCalls;
        for (BasicBlock &BB : F) {
            for (Instruction &I : BB) {
                if (auto *CI = dyn_cast<CallInst>(&I)) {
                    if (Function *C = CI->getCalledFunction()) {
                        if (isSetjmpCallName(C->getName())) SjCalls.push_back(CI);
                    }
                }
            }
        }
        for (CallInst *CI : SjCalls) {
            BasicBlock *OrigBB = CI->getParent();
            BasicBlock *ResumeBB = OrigBB->splitBasicBlock(CI->getNextNode(), "parru.sj.resume");
            // Remove default branch; we'll replace with enter -> ResumeBB.
            Instruction *OrigTerm = OrigBB->getTerminator();
            IRBuilder<> B(OrigTerm);
            AllocaInst *IdSlot = createEntryAlloca(F, RT.I64Ty, "parru.sj.id");
            AllocaInst *ResSlot = createEntryAlloca(F, RT.I32Ty, "parru.sj.res");
            Value *NewId = B.CreateCall(RT.SetjmpNextId, {}, "sj.id");
            B.CreateStore(NewId, IdSlot);
            Value *EnvPtr = CI->getArgOperand(0);
            Value *InitRet = B.CreateCall(RT.SetjmpEnter, {EnvPtr, NewId}, "sj.enter");
            B.CreateStore(InitRet, ResSlot);
            B.CreateBr(ResumeBB);
            OrigTerm->eraseFromParent();

            IRBuilder<> LoadB(&ResumeBB->front());
            Value *LoadedRet = LoadB.CreateLoad(RT.I32Ty, ResSlot, "sj.ret");
            CI->replaceAllUsesWith(LoadedRet);
            CI->eraseFromParent();

            SetjmpSite Site;
            Site.IdSlot = IdSlot;
            Site.ResultSlot = ResSlot;
            Site.ResumeBB = ResumeBB;
            SetjmpSites.push_back(Site);
        }
    }

    // Helper: emit a check for Mode == UnwindingLongjmp routing to matching setjmp or return.
    auto buildLongjmpDispatch = [&](BasicBlock *StartBB, BasicBlock *FallbackRetBB) {
        if (SetjmpSites.empty()) {
            IRBuilder<> B(StartBB);
            B.CreateBr(FallbackRetBB);
            return;
        }
        BasicBlock *CurBB = StartBB;
        for (size_t i = 0; i < SetjmpSites.size(); ++i) {
            const SetjmpSite &S = SetjmpSites[i];
            BasicBlock *NextCheckBB = (i + 1 < SetjmpSites.size())
                ? BasicBlock::Create(Ctx, "parru.lj.next", &F)
                : FallbackRetBB;
            BasicBlock *HitBB = BasicBlock::Create(Ctx, "parru.lj.hit", &F);

            IRBuilder<> B(CurBB);
            Value *Id = B.CreateLoad(RT.I64Ty, S.IdSlot, "lj.chk.id");
            Value *Matched = B.CreateCall(RT.SetjmpCheck, {Id, LjValSlot}, "lj.chk");
            Value *IsHit = B.CreateICmpNE(Matched, B.getInt32(0));
            B.CreateCondBr(IsHit, HitBB, NextCheckBB);

            IRBuilder<> HB(HitBB);
            Value *Val = HB.CreateLoad(RT.I32Ty, LjValSlot, "lj.val");
            HB.CreateStore(Val, S.ResultSlot);
            HB.CreateBr(S.ResumeBB);

            CurBB = NextCheckBB;
        }
    };

    // Dedicated unwind return block for propagating C++ exceptions / longjmp.
    BasicBlock *UnwindRetBB = BasicBlock::Create(Ctx, "parru.unwind.ret", &F);
    {
        IRBuilder<> UB(UnwindRetBB);
        emitUnwindOrNormalReturn(UB, F);
    }

    // -------------------------------------------------------------------------
    // Phase C: Lower invoke / landingpad / resume into calls + mode dispatch.
    // -------------------------------------------------------------------------
    AllocaInst *AdjSlot = nullptr;
    if (HasAnyInvoke) {
        AdjSlot = createEntryAlloca(F, RT.PtrTy, "parru.eh.adj");
        // Map each LandingPadInst to a newly inserted PHI at top of its BB.
        DenseMap<LandingPadInst *, PHINode *> LpadPhis;
        SmallVector<LandingPadInst *, 8> AllLpads;
        SmallVector<InvokeInst *, 16> AllInvokes;
        SmallVector<ResumeInst *, 8> AllResumes;

        for (BasicBlock &BB : F) {
            for (Instruction &I : BB) {
                if (auto *LP = dyn_cast<LandingPadInst>(&I)) AllLpads.push_back(LP);
                else if (auto *II = dyn_cast<InvokeInst>(&I)) AllInvokes.push_back(II);
                else if (auto *RI = dyn_cast<ResumeInst>(&I)) AllResumes.push_back(RI);
            }
        }

        // Build stable 1-based selector IDs shared between landingpad clauses
        // and @llvm.eh.typeid.for* intrinsics (mandatory for pybind11 multi-catch).
        DenseMap<Constant *, int32_t> ClauseTypeIds;
        int32_t NextSelId = 1;
        auto getOrAssignSelId = [&](Constant *C) -> int32_t {
            Constant *Key = cast<Constant>(C->stripPointerCasts());
            auto It = ClauseTypeIds.find(Key);
            if (It != ClauseTypeIds.end()) return It->second;
            int32_t Id = NextSelId++;
            ClauseTypeIds[Key] = Id;
            return Id;
        };
        for (LandingPadInst *LP : AllLpads) {
            for (unsigned i = 0; i < LP->getNumClauses(); ++i) {
                if (!LP->isCatch(i)) continue;
                Constant *Clause = LP->getClause(i);
                if (!Clause->isNullValue()) {
                    (void)getOrAssignSelId(Clause);
                }
            }
        }
        SmallVector<CallInst *, 16> TypeIdCalls;
        for (BasicBlock &BB : F) {
            for (Instruction &I : BB) {
                if (auto *CI = dyn_cast<CallInst>(&I)) {
                    if (Function *Callee = CI->getCalledFunction()) {
                        if (Callee->getIntrinsicID() == Intrinsic::eh_typeid_for) {
                            TypeIdCalls.push_back(CI);
                            if (auto *ArgC = dyn_cast<Constant>(
                                    CI->getArgOperand(0)->stripPointerCasts())) {
                                (void)getOrAssignSelId(ArgC);
                            }
                        }
                    }
                }
            }
        }
        const int32_t CatchAllSel = NextSelId++;

        // Prepare PHIs for landingpads so multiple invokes can share one landingpad.
        for (LandingPadInst *LP : AllLpads) {
            BasicBlock *LpadBB = LP->getParent();
            IRBuilder<> PB(&*LpadBB->getFirstInsertionPt());
            PHINode *Phi = PB.CreatePHI(LP->getType(), 4, "parru.lpad.val");
            LpadPhis[LP] = Phi;
        }

        for (InvokeInst *II : AllInvokes) {
            BasicBlock *OrigBB = II->getParent();
            BasicBlock *NormalBB = II->getNormalDest();
            BasicBlock *UnwindBB = II->getUnwindDest();
            LandingPadInst *LP = UnwindBB->getLandingPadInst();
            PHINode *LPPhi = LP ? LpadPhis.lookup(LP) : nullptr;

            // Create replacement CallInst in OrigBB right before invoke.
            SmallVector<Value *, 8> Args(II->args());
            IRBuilder<> CB(II);
            CallInst *CI = CB.CreateCall(II->getFunctionType(), II->getCalledOperand(), Args);
            CI->setCallingConv(II->getCallingConv());
            CI->setAttributes(II->getAttributes());
            CI->setTailCallKind(CallInst::TCK_None);
            allowCooperativeTransfer(*CI);
            CI->setMetadata("parru.from_invoke", MDNode::get(Ctx, {}));
            if (!II->getType()->isVoidTy()) {
                CI->setName(II->getName());
                II->replaceAllUsesWith(CI);
            }

            // Build mode dispatch after CI.
            Value *Mode = CB.CreateLoad(RT.I32Ty, RT.ContModeGlobal, /*isVolatile=*/true, "eh.mode");
            BasicBlock *ModeDispatchBB = BasicBlock::Create(Ctx, "parru.inv.disp", &F);
            Value *IsZero = CB.CreateICmpEQ(Mode, CB.getInt32(kModeNormal));
            CB.CreateCondBr(IsZero, NormalBB, ModeDispatchBB);

            // Fix PHI edges in NormalBB (OrigBB already predecessor, unchanged).
            // Fix PHI edges in UnwindBB: if UnwindBB had PHIs referencing OrigBB,
            // we will rewire them below to the exact incoming clause/cleanup blocks.
            SmallVector<std::pair<PHINode *, Value *>, 4> UnwindIncomingVals;
            for (PHINode &PN : UnwindBB->phis()) {
                if (&PN == LPPhi) continue;
                int Idx = PN.getBasicBlockIndex(OrigBB);
                if (Idx >= 0) {
                    UnwindIncomingVals.push_back({&PN, PN.getIncomingValue(Idx)});
                    PN.removeIncomingValue(Idx, /*DeletePHIIfEmpty=*/false);
                }
            }

            auto connectToUnwind = [&](BasicBlock *FromBB, Value *ExnObj, int32_t Sel) {
                IRBuilder<> FB(FromBB);
                // Reset mode to Normal before entering cleanup/catch body so calls
                // (e.g. invokes inside RAII destructors) do not falsely observe the
                // in-flight exception and abort via __clang_call_terminate.
                // Catch handlers receive ExnObj via LPPhi; ResumeInst re-arms mode=1.
                FB.CreateStore(FB.getInt32(kModeNormal), RT.ContModeGlobal, /*isVolatile=*/true);
                if (LPPhi) {
                    Value *Und = UndefValue::get(LPPhi->getType());
                    Value *P0 = FB.CreateInsertValue(Und, ExnObj, {0});
                    Value *P1 = FB.CreateInsertValue(P0, FB.getInt32(Sel), {1});
                    LPPhi->addIncoming(P1, FromBB);
                }
                for (auto &Pair : UnwindIncomingVals) {
                    Pair.first->addIncoming(Pair.second, FromBB);
                }
                FB.CreateBr(UnwindBB);
            };

            BasicBlock *CppExnBB = BasicBlock::Create(Ctx, "parru.inv.cpp", &F);
            BasicBlock *OtherModeBB = BasicBlock::Create(Ctx, "parru.inv.other", &F);
            {
                IRBuilder<> DB(ModeDispatchBB);
                Value *IsCpp = DB.CreateICmpEQ(Mode, DB.getInt32(kModeUnwindCppExn));
                DB.CreateCondBr(IsCpp, CppExnBB, OtherModeBB);
            }

            // On Mode == UnwindingLongjmp -> check setjmp; on Suspending -> return up.
            // (Suspend instrumentation in Phase D intercepts Mode == 3 right after CI!)
            {
                BasicBlock *LjBB = BasicBlock::Create(Ctx, "parru.inv.lj", &F);
                IRBuilder<> OB(OtherModeBB);
                Value *IsLj = OB.CreateICmpEQ(Mode, OB.getInt32(kModeUnwindLongjmp));
                OB.CreateCondBr(IsLj, LjBB, UnwindRetBB);
                buildLongjmpDispatch(LjBB, UnwindRetBB);
            }

            // Emit clause matching for C++ exception.
            {
                IRBuilder<> EB(CppExnBB);
                Value *ExnObj = EB.CreateCall(RT.EhCurrentObj, {}, "eh.obj");
                BasicBlock *CurBB = CppExnBB;

                if (LP) {
                    unsigned NumClauses = LP->getNumClauses();
                    for (unsigned i = 0; i < NumClauses; ++i) {
                        if (!LP->isCatch(i)) continue;
                        Constant *Clause = LP->getClause(i);
                        BasicBlock *MatchBB = BasicBlock::Create(Ctx, "parru.eh.match", &F);
                        if (Clause->isNullValue()) {
                            // catch(...) matches unconditionally with distinct CatchAllSel.
                            IRBuilder<> CB2(CurBB);
                            CB2.CreateBr(MatchBB);
                            connectToUnwind(MatchBB, ExnObj, CatchAllSel);
                            CurBB = nullptr;
                            break;
                        }
                        int32_t Sel = getOrAssignSelId(Clause);
                        BasicBlock *NextBB = BasicBlock::Create(Ctx, "parru.eh.next", &F);
                        IRBuilder<> CB2(CurBB);
                        Value *Matched = CB2.CreateCall(
                            RT.EhMatchClause, {ExnObj, Clause, AdjSlot}, "eh.hit");
                        Value *IsHit = CB2.CreateICmpNE(Matched, CB2.getInt32(0));
                        CB2.CreateCondBr(IsHit, MatchBB, NextBB);
                        connectToUnwind(MatchBB, ExnObj, Sel);
                        CurBB = NextBB;
                    }
                    if (CurBB) {
                        if (LP->isCleanup()) {
                            connectToUnwind(CurBB, ExnObj, 0);
                        } else {
                            IRBuilder<> NB(CurBB);
                            NB.CreateBr(UnwindRetBB);
                        }
                    }
                } else {
                    EB.CreateBr(UnwindRetBB);
                }
            }

            II->eraseFromParent();
        }

        // Replace @llvm.eh.typeid.for* calls with the exact matching selector ID.
        for (CallInst *TI : TypeIdCalls) {
            int32_t Id = 0;
            if (auto *ArgC = dyn_cast<Constant>(TI->getArgOperand(0)->stripPointerCasts())) {
                Id = ArgC->isNullValue() ? CatchAllSel : getOrAssignSelId(ArgC);
            }
            TI->replaceAllUsesWith(ConstantInt::get(RT.I32Ty, Id));
            TI->eraseFromParent();
        }

        // Remove original LandingPadInsts now that PHIs carry { exn_obj, selector }.
        for (LandingPadInst *LP : AllLpads) {
            PHINode *Phi = LpadPhis.lookup(LP);
            if (Phi) {
                if (Phi->getNumIncomingValues() == 0) {
                    Phi->replaceAllUsesWith(Constant::getNullValue(LP->getType()));
                    Phi->eraseFromParent();
                } else {
                    LP->replaceAllUsesWith(Phi);
                }
            }
            LP->eraseFromParent();
        }

        // Lower ResumeInst -> set unwind obj + mode = 1 + return zero/void.
        for (ResumeInst *RI : AllResumes) {
            IRBuilder<> RB(RI);
            Value *EhVal = RI->getValue();
            Value *ExnObj = RB.CreateExtractValue(EhVal, {0}, "res.obj");
            RB.CreateCall(RT.EhSetUnwind, {ExnObj});
            emitUnwindOrNormalReturn(RB, F);
            RI->eraseFromParent();
        }

        // Clear personality function (we no longer use Wasm/DWARF landingpads!).
        F.setPersonalityFn(nullptr);
    }

    // -------------------------------------------------------------------------
    // Phase D: Collect all suspendable / unwinding CallInsts & instrument
    //          shadow-stack Suspend/Rewind + Unwind checks.
    // -------------------------------------------------------------------------
    SmallVector<CallInst *, 32> CallsToInstrument;
    for (BasicBlock &BB : F) {
        for (Instruction &I : BB) {
            auto *CI = dyn_cast<CallInst>(&I);
            if (!CI) continue;
            if (isLeafNonSuspendCall(CI)) continue;
            CallsToInstrument.push_back(CI);
        }
    }

    // Normal exit cleanup for setjmp leave.
    if (!SetjmpSites.empty()) {
        for (BasicBlock &BB : F) {
            if (&BB == UnwindRetBB) continue;
            if (auto *RI = dyn_cast<ReturnInst>(BB.getTerminator())) {
                IRBuilder<> RB(RI);
                for (const SetjmpSite &S : SetjmpSites) {
                    Value *Id = RB.CreateLoad(RT.I64Ty, S.IdSlot);
                    RB.CreateCall(RT.SetjmpLeave, {Id});
                }
            }
        }
    }

    if (CallsToInstrument.empty()) {
        return true;
    }

    // Split each call site into its own AfterBB so we can attach both
    // SuspendSaveBB (mode == 3) and RewindEnterBB (mode == 4) cleanly.
    // First, eliminate PHIs and cross-block SSA values via entry allocas so
    // every live value across ANY suspend point lives in a deterministic stack slot!
    SmallVector<SuspendSite, 32> Sites;
    for (size_t i = 0; i < CallsToInstrument.size(); ++i) {
        CallInst *CI = CallsToInstrument[i];
        BasicBlock *CallBB = CI->getParent();
        StringRef CName = CI->getCalledFunction() ? CI->getCalledFunction()->getName() : "";

        // If CallBB already ends with `br mode==0 ? Normal : ModeDisp` from Phase C,
        // inspect so we reuse ModeDisp cleanly without double-loading mode!
        BasicBlock *AfterBB = CallBB->splitBasicBlock(CI->getNextNode(), "parru.after");
        SuspendSite S;
        S.SiteId = static_cast<uint32_t>(i + 1);
        S.Call = CI;
        S.CallBB = CallBB;
        S.AfterBB = AfterBB;
        S.IsControlTransfer = isControlTransferRuntimeCall(CName);
        S.IsSuspendCall = isSuspendRuntimeCall(CName);
        Sites.push_back(S);
    }

    const bool EhOnly = isEhOnlyMode();
    if (EhOnly) {
        // EH + setjmp/longjmp only mode: keep full unwind/landingpad/longjmp checks
        // with zero coroutine shadow-stack demotion or rewind dispatch overhead.
        for (SuspendSite &S : Sites) {
            if (S.Call->getMetadata("parru.from_invoke")) {
                continue;
            }
            BasicBlock *UnwindCheckBB = BasicBlock::Create(Ctx, "parru.unw.chk", &F);
            Instruction *OldBr = S.CallBB->getTerminator();
            {
                IRBuilder<> B(OldBr);
                Value *Mode = B.CreateLoad(RT.I32Ty, RT.ContModeGlobal, /*isVolatile=*/true, "call.mode");
                Value *IsZero = B.CreateICmpEQ(Mode, B.getInt32(kModeNormal));
                B.CreateCondBr(IsZero, S.AfterBB, UnwindCheckBB);
                OldBr->eraseFromParent();
            }
            {
                IRBuilder<> UB(UnwindCheckBB);
                if (SetjmpSites.empty()) {
                    UB.CreateBr(UnwindRetBB);
                } else {
                    Value *Mode = UB.CreateLoad(RT.I32Ty, RT.ContModeGlobal, /*isVolatile=*/true, "unw.mode");
                    Value *IsLj = UB.CreateICmpEQ(Mode, UB.getInt32(kModeUnwindLongjmp));
                    BasicBlock *LjBB = BasicBlock::Create(Ctx, "parru.call.lj", &F);
                    UB.CreateCondBr(IsLj, LjBB, UnwindRetBB);
                    buildLongjmpDispatch(LjBB, UnwindRetBB);
                }
            }
        }
        return true;
    }

    // Collect every SSA value defined before a call site and used after it.
    // Step D.1: Demote all PHIs (makes shadow-stack save/restore trivial and
    // immune to dominance bugs).
    {
        SmallVector<PHINode *, 32> Phis;
        for (BasicBlock &BB : F) {
            for (Instruction &I : BB) {
                if (auto *PN = dyn_cast<PHINode>(&I)) Phis.push_back(PN);
            }
        }
        Instruction *AllocaPt = &*F.getEntryBlock().getFirstInsertionPt();
        for (PHINode *PN : Phis) {
            DemotePHIToStack(PN, AllocaPt->getIterator());
        }
    }

    // Step D.2: Demote every non-AllocaInst instruction used outside its own BB
    // (or across a call site) into a static entry-block alloca!
    // We also spill all used function Arguments because on inner rewind
    // re-entries callers pass dummy/null args (including indirect fn-ptr args).
    SmallVector<AllocaInst *, 32> SpillSlots;
    SmallPtrSet<AllocaInst *, 32> SpillSlotSet;
    DenseMap<CallInst *, AllocaInst *> RetSlots;
    {
        SmallPtrSet<Instruction *, 16> ForceDemote;
        for (const SuspendSite &S : Sites) {
            if (auto *CalleeI = dyn_cast<Instruction>(S.Call->getCalledOperand())) {
                if (!(isa<AllocaInst>(CalleeI) &&
                      cast<AllocaInst>(CalleeI)->getParent() == &F.getEntryBlock())) {
                    ForceDemote.insert(CalleeI);
                }
            }
            if (!S.Call->getType()->isVoidTy() && !S.Call->use_empty()) {
                ForceDemote.insert(S.Call);
            }
        }
        SmallVector<Instruction *, 64> ToDemote;
        for (BasicBlock &BB : F) {
            for (Instruction &I : BB) {
                if (isa<AllocaInst>(&I) || I.getType()->isVoidTy() || I.isTerminator()) continue;
                bool NeedsDemote = ForceDemote.contains(&I);
                if (!NeedsDemote) {
                    for (Use &U : I.uses()) {
                        Instruction *UserI = dyn_cast<Instruction>(U.getUser());
                        if (!UserI) continue;
                        if (UserI->getParent() != &BB) {
                            NeedsDemote = true;
                            break;
                        }
                    }
                }
                if (NeedsDemote) ToDemote.push_back(&I);
            }
        }
        Instruction *AllocaPt = &*F.getEntryBlock().getFirstInsertionPt();
        for (Instruction *I : ToDemote) {
            if (I->getParent() == UnwindRetBB) continue;
            auto *AsCall = dyn_cast<CallInst>(I);
            AllocaInst *Slot = DemoteRegToStack(*I, /*VolatileLoads=*/false, AllocaPt->getIterator());
            if (Slot && SpillSlotSet.insert(Slot).second) {
                SpillSlots.push_back(Slot);
            }
            if (AsCall && Slot) {
                RetSlots[AsCall] = Slot;
            }
        }
        for (Instruction &I : F.getEntryBlock()) {
            if (auto *AI = dyn_cast<AllocaInst>(&I)) {
                if (AI == AdjSlot || AI == LjValSlot) continue;
                if (AI->getName().ends_with(".reg2mem") && SpillSlotSet.insert(AI).second) {
                    SpillSlots.push_back(AI);
                }
            }
        }
    }

    // Capture a single compact StructType holding all SpillSlots + Argument values
    // for 1-call shadow-stack push/pop per frame!
    SmallVector<Type *, 32> FrameFieldTypes;
    for (AllocaInst *Slot : SpillSlots) {
        FrameFieldTypes.push_back(Slot->getAllocatedType());
    }
    SmallVector<AllocaInst *, 8> ArgAllocas;
    SmallVector<Argument *, 8> SpilledArgs;
    for (Argument &Arg : F.args()) {
        if (Arg.use_empty()) continue;
        AllocaInst *ASlot = createEntryAlloca(F, Arg.getType(), "parru.arg.slot");
        SpilledArgs.push_back(&Arg);
        ArgAllocas.push_back(ASlot);
        FrameFieldTypes.push_back(Arg.getType());
    }

    // Note: keep entry allocas grouped before NormalStart!
    BasicBlock &EntryBB = F.getEntryBlock();
    Instruction *SplitPt = firstNonAlloca(EntryBB);
    BasicBlock *NormalEntryBB = EntryBB.splitBasicBlock(SplitPt, "parru.normal.entry");

    // Store spilled arguments at top of NormalEntryBB (skipped on Rewinding!),
    // strictly BEFORE any reloaded use inserted in NormalEntryBB.
    {
        for (size_t i = 0; i < SpilledArgs.size(); ++i) {
            Argument *Arg = SpilledArgs[i];
            AllocaInst *ASlot = ArgAllocas[i];
            SmallVector<Use *, 8> Uses;
            for (Use &U : Arg->uses()) Uses.push_back(&U);
            for (Use *U : Uses) {
                auto *UI = cast<Instruction>(U->getUser());
                IRBuilder<> LB(UI);
                Value *Reload = LB.CreateLoad(Arg->getType(), ASlot);
                U->set(Reload);
            }
        }
        IRBuilder<> AB(&*NormalEntryBB->begin());
        for (size_t i = 0; i < SpilledArgs.size(); ++i) {
            AB.CreateStore(SpilledArgs[i], ArgAllocas[i]);
        }
    }

    // Ensure a non-zero frame struct so push/pop always gets a valid pointer.
    bool HasFrameFields = !FrameFieldTypes.empty();
    StructType *FrameTy = HasFrameFields
        ? StructType::get(Ctx, FrameFieldTypes)
        : StructType::get(Ctx, ArrayRef<Type *>{RT.I32Ty});
    uint64_t FrameBytes = HasFrameFields ? DL.getTypeAllocSize(FrameTy).getFixedValue() : 0;
    AllocaInst *FrameAlloca = HasFrameFields
        ? createEntryAlloca(F, FrameTy, "parru.cont.frame")
        : nullptr;
    AllocaInst *SiteIdSlot = createEntryAlloca(F, RT.I32Ty, "parru.susp.site");

    // Emit RewindDispatchBB executed when Mode == PARRU_CONT_REWINDING (4).
    BasicBlock *RewindDispatchBB = BasicBlock::Create(Ctx, "parru.rewind.disp", &F);
    SwitchInst *RewindSwitch = nullptr;
    {
        IRBuilder<> RB(RewindDispatchBB);
        Value *SiteId = RB.CreateCall(RT.ContPopU32, {}, "rewind.site");
        if (HasFrameFields) {
            RB.CreateCall(RT.ContPop, {FrameAlloca, RB.getInt64(FrameBytes)});
            unsigned fidx = 0;
            for (AllocaInst *Slot : SpillSlots) {
                Value *FP = RB.CreateStructGEP(FrameTy, FrameAlloca, fidx++);
                Value *V = RB.CreateLoad(Slot->getAllocatedType(), FP);
                RB.CreateStore(V, Slot);
            }
            for (AllocaInst *ASlot : ArgAllocas) {
                Value *FP = RB.CreateStructGEP(FrameTy, FrameAlloca, fidx++);
                Value *V = RB.CreateLoad(ASlot->getAllocatedType(), FP);
                RB.CreateStore(V, ASlot);
            }
        }
        RewindSwitch = RB.CreateSwitch(SiteId, UnwindRetBB, Sites.size());
    }

    // Rewire EntryBB terminator: if Mode == Rewinding -> RewindDispatchBB, else NormalEntryBB.
    {
        Instruction *OldTerm = EntryBB.getTerminator();
        IRBuilder<> EB(OldTerm);
        Value *Mode = EB.CreateLoad(RT.I32Ty, RT.ContModeGlobal, /*isVolatile=*/true, "entry.mode");
        Value *IsRewind = EB.CreateICmpEQ(Mode, EB.getInt32(kModeRewinding));
        EB.CreateCondBr(IsRewind, RewindDispatchBB, NormalEntryBB);
        OldTerm->eraseFromParent();
    }

    // Single shared suspend-save block per function (O(Sites + SpillSlots) IR!).
    BasicBlock *CommonSaveBB = BasicBlock::Create(Ctx, "parru.susp.save.common", &F);
    {
        IRBuilder<> SB(CommonSaveBB);
        if (HasFrameFields) {
            unsigned fidx = 0;
            for (AllocaInst *Slot : SpillSlots) {
                Value *V = SB.CreateLoad(Slot->getAllocatedType(), Slot);
                Value *FP = SB.CreateStructGEP(FrameTy, FrameAlloca, fidx++);
                SB.CreateStore(V, FP);
            }
            for (AllocaInst *ASlot : ArgAllocas) {
                Value *V = SB.CreateLoad(ASlot->getAllocatedType(), ASlot);
                Value *FP = SB.CreateStructGEP(FrameTy, FrameAlloca, fidx++);
                SB.CreateStore(V, FP);
            }
            SB.CreateCall(RT.ContPush, {FrameAlloca, SB.getInt64(FrameBytes)});
        }
        Value *Sid = SB.CreateLoad(RT.I32Ty, SiteIdSlot, "susp.site.val");
        SB.CreateCall(RT.ContPushU32, {Sid});
        emitUnwindOrNormalReturn(SB, F);
    }

    // Instrument every collected call site with a 2-instruction stub to CommonSaveBB!
    for (SuspendSite &S : Sites) {
        BasicBlock *SaveBB = BasicBlock::Create(Ctx, "parru.susp.save", &F);
        {
            IRBuilder<> SB(SaveBB);
            SB.CreateStore(SB.getInt32(S.SiteId), SiteIdSlot);
            SB.CreateBr(CommonSaveBB);
        }
        BasicBlock *PostCheckBB = BasicBlock::Create(Ctx, "parru.post.chk", &F);
        BasicBlock *UnwindCheckBB = BasicBlock::Create(Ctx, "parru.unw.chk", &F);
        BasicBlock *RewindCallBB = BasicBlock::Create(Ctx, "parru.rew.call", &F);

        // Use S.Call->getParent() (NOT S.CallBB!) because splitting EntryBB above
        // moved entry-block calls into NormalEntryBB.
        Instruction *OldBr = S.Call->getParent()->getTerminator();
        {
            IRBuilder<> B(OldBr);
            Value *Mode = B.CreateLoad(RT.I32Ty, RT.ContModeGlobal, /*isVolatile=*/true, "call.mode");
            Value *IsZero = B.CreateICmpEQ(Mode, B.getInt32(kModeNormal));
            B.CreateCondBr(IsZero, S.AfterBB, PostCheckBB);
            OldBr->eraseFromParent();
        }
        {
            IRBuilder<> PB(PostCheckBB);
            Value *Mode = PB.CreateLoad(RT.I32Ty, RT.ContModeGlobal, /*isVolatile=*/true, "post.mode");
            Value *IsSusp = PB.CreateICmpEQ(Mode, PB.getInt32(kModeSuspending));
            BasicBlock *NonSuspBB = S.Call->getMetadata("parru.from_invoke")
                ? S.AfterBB
                : UnwindCheckBB;
            PB.CreateCondBr(IsSusp, SaveBB, NonSuspBB);
        }
        {
            IRBuilder<> UB(UnwindCheckBB);
            if (S.Call->getMetadata("parru.from_invoke")) {
                UB.CreateBr(UnwindRetBB);
            } else {
                Value *Mode = UB.CreateLoad(RT.I32Ty, RT.ContModeGlobal, /*isVolatile=*/true, "unw.mode");
                Value *IsLj = UB.CreateICmpEQ(Mode, UB.getInt32(kModeUnwindLongjmp));
                BasicBlock *LjBB = BasicBlock::Create(Ctx, "parru.call.lj", &F);
                UB.CreateCondBr(IsLj, LjBB, UnwindRetBB);
                buildLongjmpDispatch(LjBB, UnwindRetBB);
            }
        }

        {
            IRBuilder<> RB(RewindCallBB);
            SmallVector<Value *, 8> RArgs;
            for (Value *ArgV : S.Call->args()) {
                Value *Reloaded = nullptr;
                if (auto *LI = dyn_cast<LoadInst>(ArgV)) {
                    if (auto *AI = dyn_cast<AllocaInst>(LI->getPointerOperand())) {
                        if (AI->getParent() == &EntryBB &&
                            AI->getAllocatedType() == LI->getType()) {
                            Reloaded = RB.CreateLoad(LI->getType(), AI);
                        }
                    }
                }
                if (Reloaded) {
                    RArgs.push_back(Reloaded);
                } else if (isa<Constant>(ArgV) || (isa<AllocaInst>(ArgV) &&
                    cast<AllocaInst>(ArgV)->getParent() == &EntryBB)) {
                    RArgs.push_back(ArgV);
                } else {
                    RArgs.push_back(Constant::getNullValue(ArgV->getType()));
                }
            }
            Value *CalleeOp = S.Call->getCalledOperand();
            bool CanReenter = isa<Function>(CalleeOp);
            if (!CanReenter) {
                if (auto *LI = dyn_cast<LoadInst>(CalleeOp)) {
                    if (auto *AI = dyn_cast<AllocaInst>(LI->getPointerOperand())) {
                        if (AI->getParent() == &EntryBB &&
                            AI->getAllocatedType() == LI->getType() &&
                            LI->getType()->isPointerTy()) {
                            CalleeOp = RB.CreateLoad(LI->getType(), AI);
                            CanReenter = true;
                        }
                    }
                }
            }
            if (CanReenter) {
                CallInst *RCI = RB.CreateCall(S.Call->getFunctionType(), CalleeOp, RArgs);
                RCI->setCallingConv(S.Call->getCallingConv());
                RCI->setAttributes(S.Call->getAttributes());
                allowCooperativeTransfer(*RCI);
                RCI->setTailCallKind(CallInst::TCK_None);
                if (AllocaInst *RSlot = RetSlots.lookup(S.Call)) {
                    RB.CreateStore(RCI, RSlot);
                } else if (!S.Call->getType()->isVoidTy() && S.Call->hasOneUse()) {
                    if (auto *SI = dyn_cast<StoreInst>(*S.Call->user_begin())) {
                        if (auto *AI = dyn_cast<AllocaInst>(SI->getPointerOperand())) {
                            if (AI->getParent() == &EntryBB) {
                                RB.CreateStore(RCI, AI);
                            }
                        }
                    }
                }
                Value *Mode = RB.CreateLoad(RT.I32Ty, RT.ContModeGlobal, /*isVolatile=*/true, "rew.mode");
                Value *IsZero = RB.CreateICmpEQ(Mode, RB.getInt32(kModeNormal));
                RB.CreateCondBr(IsZero, S.AfterBB, PostCheckBB);
            } else {
                RB.CreateBr(UnwindRetBB);
            }
            RewindSwitch->addCase(RB.getInt32(S.SiteId), RewindCallBB);
        }
    }

    return true;
}

class ParruL4ContEhPass : public llvm::detail::PassInfoMixin<ParruL4ContEhPass> {
public:
    static bool isRequired() { return true; }
    PreservedAnalyses run(Module &M, ModuleAnalysisManager &) {
        if (M.getNamedMetadata("parru.no_cont_pass")) {
            return PreservedAnalyses::all();
        }
        SmallVector<Function *, 32> Work;
        for (Function &F : M) {
            if (functionNeedsTransform(F)) {
                Work.push_back(&F);
            }
        }
        if (Work.empty()) {
            return PreservedAnalyses::all();
        }
        RuntimeDecls RT(M);
        bool Changed = false;
        for (Function *F : Work) {
            if (transformFunction(*F, RT)) {
                Changed = true;
            }
        }
        return Changed ? PreservedAnalyses::none() : PreservedAnalyses::all();
    }
};

} // namespace

extern "C" LLVM_ATTRIBUTE_WEAK PassPluginLibraryInfo llvmGetPassPluginInfo() {
    return {
        LLVM_PLUGIN_API_VERSION,
        "ParruL4ContEhPass",
        "0.0.2",
        [](PassBuilder &PB) {
            PB.registerPipelineParsingCallback(
                [](StringRef Name, ModulePassManager &MPM,
                   ArrayRef<PassBuilder::PipelineElement>) {
                    if (Name == "parru-l4-cont-eh") {
                        MPM.addPass(ParruL4ContEhPass());
                        return true;
                    }
                    return false;
                });
            PB.registerOptimizerLastEPCallback(
                [](ModulePassManager &MPM, OptimizationLevel, ThinOrFullLTOPhase) {
                    MPM.addPass(ParruL4ContEhPass());
                });
        }};
}
