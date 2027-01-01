/* Bridge linking LLVM 24 libc++'s real std::bad_alloc & core exception vtables/typeinfos
 * into the single-instance L4-OS exception runtime exported by parru-cpython-dyn*.wasm.
 */
#include <new>
#include <typeinfo>
#include <exception>
#include <parru_l4_cont.h>

namespace std {

exception::~exception() noexcept = default;
const char* exception::what() const noexcept { return "std::exception"; }

bad_exception::~bad_exception() noexcept = default;
const char* bad_exception::what() const noexcept { return "std::bad_exception"; }

bad_alloc::bad_alloc() noexcept = default;
bad_alloc::~bad_alloc() noexcept = default;
const char* bad_alloc::what() const noexcept { return "std::bad_alloc"; }

bad_array_new_length::bad_array_new_length() noexcept = default;
bad_array_new_length::~bad_array_new_length() noexcept = default;
const char* bad_array_new_length::what() const noexcept { return "std::bad_array_new_length"; }

bad_cast::bad_cast() noexcept = default;
bad_cast::~bad_cast() noexcept = default;
const char* bad_cast::what() const noexcept { return "std::bad_cast"; }

bad_typeid::bad_typeid() noexcept = default;
bad_typeid::~bad_typeid() noexcept = default;
const char* bad_typeid::what() const noexcept { return "std::bad_typeid"; }

}  // namespace std

static void *parru_construct_bad_alloc(void *slot, size_t cap) {
    if (cap < sizeof(std::bad_alloc)) {
        return nullptr;
    }
    return new (slot) std::bad_alloc();
}

extern "C" void parru_libcxx_register_eh_bridge(void) {
    parru_l4_rtti_init();
    parru_l4_eh_set_bad_alloc_hook(parru_construct_bad_alloc, &typeid(std::bad_alloc));
}

__attribute__((constructor)) static void parru_libcxx_eh_bridge_ctor(void) {
    parru_libcxx_register_eh_bridge();
}
