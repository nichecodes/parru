//! PyO3 `0.30.1` (`abi3-py315`, free-threading-safe) bindings over Parru's Astral `uv 0.14.0`
//! (`=0.0.110`) environment/TOML/venv engine and provider-agnostic artifact CDN client.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use parru_runtime::EngineIsaPolicy;
use parru_runtime::artifact_cdn::{
    ArtifactRegistry, ArtifactRegistryConfig, CdnFetchedArtifact, CdnMirror,
};
use parru_runtime::uv_env::{
    DistributionGraphNode, ParruEnvToml, PyProjectSpec, PythonEnvPlan, RuntimeSupplyPlan,
    UvLockGraph, UvVenvConfig, UvVenvSummary, configure_uv_venv as rt_configure_uv_venv,
    inspect_uv_venv as rt_inspect_uv_venv, parse_pep723_script as rt_parse_pep723_script,
    plan_env_subset as rt_plan_env_subset, plan_runtime_supply as rt_plan_runtime_supply,
};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};

use crate::ParruNativeError;

fn map_err(err: String) -> PyErr {
    ParruNativeError::new_err(err)
}

fn isa_policy(allow_scientific_v128: bool) -> EngineIsaPolicy {
    if allow_scientific_v128 {
        EngineIsaPolicy::scientific_bundle_opt_in()
    } else {
        EngineIsaPolicy::core_strict()
    }
}

fn venv_summary_to_dict(py: Python<'_>, s: &UvVenvSummary) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("root", s.root.to_string_lossy().into_owned())?;
    d.set_item(
        "python_executable",
        s.python_executable.to_string_lossy().into_owned(),
    )?;
    d.set_item("python_version", &s.python_version)?;
    d.set_item("implementation_name", &s.implementation_name)?;
    d.set_item("is_uv", s.is_uv)?;
    d.set_item("is_seed", s.is_seed)?;
    d.set_item(
        "include_system_site_packages",
        s.include_system_site_packages,
    )?;
    d.set_item("relocatable", s.relocatable)?;
    let sites = PyList::empty(py);
    for p in &s.site_packages {
        sites.append(p.to_string_lossy().into_owned())?;
    }
    d.set_item("site_packages", sites)?;
    let dists = PyList::empty(py);
    for dist in &s.installed_distributions {
        let dd = PyDict::new(py);
        dd.set_item("name", &dist.name)?;
        dd.set_item("version", &dist.version)?;
        dd.set_item("requires_dist", &dist.requires_dist)?;
        dists.append(dd)?;
    }
    d.set_item("installed_distributions", dists)?;
    Ok(d.unbind())
}

fn env_toml_to_dict(py: Python<'_>, cfg: &ParruEnvToml) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("schema", &cfg.schema)?;
    d.set_item(
        "source_path",
        cfg.source_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    )?;
    d.set_item("base_dir", cfg.base_dir.to_string_lossy().into_owned())?;

    let rt = PyDict::new(py);
    rt.set_item("python", &cfg.runtime.python)?;
    rt.set_item("mode", &cfg.runtime.mode)?;
    rt.set_item("variant", &cfg.runtime.variant)?;
    rt.set_item("allow_scientific_v128", cfg.runtime.allow_scientific_v128)?;
    rt.set_item("auto_link_bundles", cfg.runtime.auto_link_bundles)?;
    rt.set_item(
        "pyproject",
        cfg.runtime
            .pyproject
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    )?;
    rt.set_item(
        "uv_lock",
        cfg.runtime
            .uv_lock
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    )?;
    d.set_item("runtime", rt)?;

    let cdn = PyDict::new(py);
    cdn.set_item("release", &cfg.cdn.release)?;
    cdn.set_item(
        "cache_dir",
        cfg.cdn
            .cache_dir
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    )?;
    cdn.set_item("offline", cfg.cdn.offline)?;
    cdn.set_item("allow_http_plaintext", cfg.cdn.allow_http_plaintext)?;
    let mirrors = PyList::empty(py);
    for m in &cfg.cdn.mirrors {
        let md = PyDict::new(py);
        md.set_item("kind", m.kind_name())?;
        md.set_item("index_url", m.index_url())?;
        match m {
            CdnMirror::CloudflareR2 { base_url, release }
            | CdnMirror::Http { base_url, release } => {
                md.set_item("base_url", base_url)?;
                md.set_item("release", release)?;
            }
            CdnMirror::GithubReleases {
                owner,
                repo,
                tag,
                base_url,
            } => {
                md.set_item("owner", owner)?;
                md.set_item("repo", repo)?;
                md.set_item("tag", tag)?;
                md.set_item("base_url", base_url)?;
            }
            CdnMirror::Local { root } => {
                md.set_item("root", root.to_string_lossy().into_owned())?;
            }
        }
        mirrors.append(md)?;
    }
    cdn.set_item("mirrors", mirrors)?;
    d.set_item("cdn", cdn)?;

    let venv = PyDict::new(py);
    venv.set_item(
        "path",
        cfg.venv
            .path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    )?;
    venv.set_item("prompt", &cfg.venv.prompt)?;
    venv.set_item("system_site_packages", cfg.venv.system_site_packages)?;
    venv.set_item("relocatable", cfg.venv.relocatable)?;
    venv.set_item("seed", cfg.venv.seed)?;
    venv.set_item("clear", cfg.venv.clear)?;
    venv.set_item("allow_existing", cfg.venv.allow_existing)?;
    venv.set_item(
        "python_executable",
        cfg.venv
            .python_executable
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    )?;
    d.set_item("venv", venv)?;

    let sup = PyDict::new(py);
    sup.set_item("packages", &cfg.supply.packages)?;
    sup.set_item("extras", &cfg.supply.extras)?;
    sup.set_item("groups", &cfg.supply.groups)?;
    sup.set_item(
        "include_project_dependencies",
        cfg.supply.include_project_dependencies,
    )?;
    sup.set_item("allow", &cfg.supply.allow)?;
    sup.set_item("exclude", &cfg.supply.exclude)?;
    sup.set_item("bundles", &cfg.supply.bundles)?;
    sup.set_item("index_url", &cfg.supply.index_url)?;
    let find_links: Vec<String> = cfg
        .supply
        .find_links
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    sup.set_item("find_links", find_links)?;
    sup.set_item("offline", cfg.supply.offline)?;
    d.set_item("supply", sup)?;

    let envs = PyDict::new(py);
    for (name, spec) in &cfg.envs {
        let ed = PyDict::new(py);
        ed.set_item("extends", &spec.extends)?;
        ed.set_item("packages", &spec.packages)?;
        ed.set_item("extras", &spec.extras)?;
        ed.set_item("groups", &spec.groups)?;
        ed.set_item("exclude", &spec.exclude)?;
        ed.set_item("bundles", &spec.bundles)?;
        ed.set_item("auto_link", spec.auto_link)?;
        ed.set_item("allow_scientific_v128", spec.allow_scientific_v128)?;
        ed.set_item("strict_isolation", spec.strict_isolation)?;
        ed.set_item("prompt", &spec.prompt)?;
        ed.set_item("env_vars", &spec.env_vars)?;
        envs.set_item(name, ed)?;
    }
    d.set_item("envs", envs)?;
    Ok(d.unbind())
}

fn pyproject_to_dict(py: Python<'_>, pp: &PyProjectSpec) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("name", &pp.name)?;
    d.set_item("version", &pp.version)?;
    d.set_item("requires_python", &pp.requires_python)?;
    d.set_item("dependencies", &pp.dependencies)?;
    d.set_item("optional_dependencies", &pp.optional_dependencies)?;
    d.set_item("dependency_groups", &pp.dependency_groups)?;
    d.set_item("default_groups", &pp.default_groups)?;
    d.set_item("dev_dependencies", &pp.dev_dependencies)?;
    d.set_item("constraint_dependencies", &pp.constraint_dependencies)?;
    d.set_item("override_dependencies", &pp.override_dependencies)?;
    d.set_item("exclude_dependencies", &pp.exclude_dependencies)?;
    d.set_item(
        "source_path",
        pp.source_path
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned()),
    )?;
    if let Some(ta) = &pp.parru {
        d.set_item("parru", env_toml_to_dict(py, ta)?)?;
    } else {
        d.set_item("parru", py.None())?;
    }
    Ok(d.unbind())
}

fn supply_plan_to_dict(py: Python<'_>, p: &RuntimeSupplyPlan) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("packages", &p.packages)?;
    d.set_item("package_names", &p.package_names)?;
    d.set_item("bundles", &p.bundles)?;
    d.set_item("excluded_packages", &p.excluded_packages)?;
    d.set_item("variant", &p.variant)?;
    d.set_item("allow_scientific_v128", p.allow_scientific_v128)?;
    d.set_item("auto_link_bundles", p.auto_link_bundles)?;
    d.set_item("index_url", &p.index_url)?;
    let find_links: Vec<String> = p
        .find_links
        .iter()
        .map(|x| x.to_string_lossy().into_owned())
        .collect();
    d.set_item("find_links", find_links)?;
    d.set_item("offline", p.offline)?;
    d.set_item("plan_sha256", &p.plan_sha256)?;
    Ok(d.unbind())
}

fn env_plan_to_dict(py: Python<'_>, p: &PythonEnvPlan) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("env_name", &p.env_name)?;
    d.set_item("python_packages", &p.python_packages)?;
    d.set_item("python_package_versions", &p.python_package_versions)?;
    d.set_item("native_bundles", &p.native_bundles)?;
    d.set_item("excluded_from_supply", &p.excluded_from_supply)?;
    d.set_item("denied_bundles", &p.denied_bundles)?;
    d.set_item("auto_link", p.auto_link)?;
    d.set_item("variant", &p.variant)?;
    d.set_item("allow_scientific_v128", p.allow_scientific_v128)?;
    d.set_item("strict_isolation", p.strict_isolation)?;
    d.set_item("prompt", &p.prompt)?;
    d.set_item("env_vars", &p.env_vars)?;
    d.set_item("pyvenv_cfg_text", &p.pyvenv_cfg_text)?;
    d.set_item("plan_sha256", &p.plan_sha256)?;
    Ok(d.unbind())
}

fn fetched_artifact_to_dict(py: Python<'_>, a: &CdnFetchedArtifact) -> PyResult<Py<PyDict>> {
    let d = PyDict::new(py);
    d.set_item("key", &a.key)?;
    d.set_item("path", a.path.to_string_lossy().into_owned())?;
    d.set_item("sha256", &a.sha256)?;
    d.set_item("size_bytes", a.size_bytes)?;
    d.set_item("cache_hit", a.cache_hit)?;
    d.set_item("source_url", &a.source_url)?;
    Ok(d.unbind())
}

fn extract_dist_nodes(raw: Vec<Bound<'_, PyDict>>) -> PyResult<Vec<DistributionGraphNode>> {
    let mut out = Vec::with_capacity(raw.len());
    for d in raw {
        let name: String = d
            .get_item("name")?
            .ok_or_else(|| map_err("distribution dict missing 'name'".to_owned()))?
            .extract()?;
        let version: String = d
            .get_item("version")?
            .map(|v| v.extract::<String>())
            .transpose()?
            .unwrap_or_else(|| "0".to_owned());
        let requires_dist: Vec<String> = d
            .get_item("requires_dist")?
            .map(|v| v.extract::<Vec<String>>())
            .transpose()?
            .unwrap_or_default();
        out.push(DistributionGraphNode {
            name,
            version,
            requires_dist,
        });
    }
    Ok(out)
}

#[pyfunction]
#[pyo3(signature = (
    path,
    prompt = None,
    python_executable = None,
    system_site_packages = false,
    relocatable = false,
    seed = false,
    clear = false,
    allow_existing = false,
    parru_env = None,
    parru_supply_sha256 = None,
))]
#[allow(clippy::too_many_arguments)]
pub fn configure_uv_venv(
    py: Python<'_>,
    path: String,
    prompt: Option<String>,
    python_executable: Option<String>,
    system_site_packages: bool,
    relocatable: bool,
    seed: bool,
    clear: bool,
    allow_existing: bool,
    parru_env: Option<String>,
    parru_supply_sha256: Option<String>,
) -> PyResult<Py<PyDict>> {
    let cfg = UvVenvConfig {
        path: PathBuf::from(path),
        prompt,
        python_executable: python_executable.map(PathBuf::from),
        system_site_packages,
        relocatable,
        seed,
        clear,
        allow_existing,
        parru_env,
        parru_supply_sha256,
    };
    let summary = py
        .detach(move || rt_configure_uv_venv(&cfg))
        .map_err(map_err)?;
    venv_summary_to_dict(py, &summary)
}

#[pyfunction]
pub fn inspect_uv_venv(py: Python<'_>, path: String) -> PyResult<Py<PyDict>> {
    let p = PathBuf::from(path);
    let summary = py.detach(move || rt_inspect_uv_venv(&p)).map_err(map_err)?;
    venv_summary_to_dict(py, &summary)
}

#[pyfunction]
pub fn parse_pyproject_toml(py: Python<'_>, path: String) -> PyResult<Py<PyDict>> {
    let p = PathBuf::from(path);
    let spec = py
        .detach(move || PyProjectSpec::load_from_path(&p))
        .map_err(map_err)?;
    pyproject_to_dict(py, &spec)
}

#[pyfunction]
pub fn parse_parru_toml(py: Python<'_>, path: String) -> PyResult<Py<PyDict>> {
    let p = PathBuf::from(path);
    let cfg = py
        .detach(move || ParruEnvToml::load_from_path(&p))
        .map_err(map_err)?;
    env_toml_to_dict(py, &cfg)
}

#[pyfunction]
pub fn parse_uv_lock(py: Python<'_>, path: String) -> PyResult<Py<PyDict>> {
    let p = PathBuf::from(path);
    let graph = py
        .detach(move || UvLockGraph::load_from_path(&p))
        .map_err(map_err)?;
    let d = PyDict::new(py);
    d.set_item("version", graph.version)?;
    let pkgs = PyDict::new(py);
    for (name, pkg) in graph.packages {
        let pd = PyDict::new(py);
        pd.set_item("name", pkg.name)?;
        pd.set_item("version", pkg.version)?;
        pd.set_item("dependencies", pkg.dependencies)?;
        pd.set_item("has_pure_python_wheel", pkg.has_pure_python_wheel)?;
        pd.set_item("wheel_hashes", pkg.wheel_hashes)?;
        pkgs.set_item(name, pd)?;
    }
    d.set_item("packages", pkgs)?;
    Ok(d.unbind())
}

#[pyfunction]
pub fn parse_pep723_script(py: Python<'_>, source: String) -> PyResult<Option<Py<PyDict>>> {
    let parsed = py
        .detach(move || rt_parse_pep723_script(&source))
        .map_err(map_err)?;
    let Some(spec) = parsed else {
        return Ok(None);
    };
    let d = PyDict::new(py);
    d.set_item("requires_python", spec.requires_python)?;
    d.set_item("dependencies", spec.dependencies)?;
    d.set_item("raw_toml", spec.raw_toml)?;
    if let Some(ta) = &spec.parru {
        d.set_item("parru", env_toml_to_dict(py, ta)?)?;
    } else {
        d.set_item("parru", py.None())?;
    }
    Ok(Some(d.unbind()))
}

#[pyfunction]
#[pyo3(signature = (toml_path, allow_scientific_v128 = false))]
pub fn plan_runtime_supply(
    py: Python<'_>,
    toml_path: String,
    allow_scientific_v128: bool,
) -> PyResult<Py<PyDict>> {
    let p = PathBuf::from(toml_path);
    let policy = isa_policy(allow_scientific_v128);
    let plan = py
        .detach(move || {
            let cfg = ParruEnvToml::load_from_path(&p)?;
            rt_plan_runtime_supply(&cfg, policy)
        })
        .map_err(map_err)?;
    supply_plan_to_dict(py, &plan)
}

#[pyfunction]
#[pyo3(signature = (
    toml_path = None,
    env_name = "",
    supplied_dists = None,
    supplied_bundles = None,
    extra_packages = None,
    extra_bundles = None,
    extra_exclude = None,
    script_source = None,
    allow_scientific_v128 = false,
))]
#[allow(clippy::too_many_arguments)]
pub fn plan_env_subset(
    py: Python<'_>,
    toml_path: Option<String>,
    env_name: &str,
    supplied_dists: Option<Vec<Bound<'_, PyDict>>>,
    supplied_bundles: Option<Vec<String>>,
    extra_packages: Option<Vec<String>>,
    extra_bundles: Option<Vec<String>>,
    extra_exclude: Option<Vec<String>>,
    script_source: Option<String>,
    allow_scientific_v128: bool,
) -> PyResult<Py<PyDict>> {
    let dists = match supplied_dists {
        Some(list) => extract_dist_nodes(list)?,
        None => Vec::new(),
    };
    let bundles_set: BTreeSet<String> = supplied_bundles.unwrap_or_default().into_iter().collect();
    let ex_pkgs = extra_packages.unwrap_or_default();
    let ex_bundles = extra_bundles.unwrap_or_default();
    let ex_excl = extra_exclude.unwrap_or_default();
    let env_owned = env_name.to_owned();
    let policy = isa_policy(allow_scientific_v128);
    let plan = py
        .detach(move || {
            let cfg = match toml_path {
                Some(p) => ParruEnvToml::load_from_path(Path::new(&p))?,
                None => ParruEnvToml::default(),
            };
            rt_plan_env_subset(
                &cfg,
                &env_owned,
                &dists,
                &bundles_set,
                &ex_pkgs,
                &ex_bundles,
                &ex_excl,
                script_source.as_deref(),
                policy,
            )
        })
        .map_err(map_err)?;
    env_plan_to_dict(py, &plan)
}

/// Thread-safe, GIL-released wrapper over `ArtifactRegistry`.
#[pyclass(name = "PyArtifactRegistry", frozen)]
pub struct PyArtifactRegistry {
    inner: ArtifactRegistry,
}

#[pymethods]
impl PyArtifactRegistry {
    #[new]
    #[pyo3(signature = (
        mirrors,
        cache_dir = None,
        release_tag = None,
        offline = false,
        allow_http_plaintext = false,
        connect_timeout_ms = 10000,
        read_timeout_ms = 60000,
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        mirrors: Vec<String>,
        cache_dir: Option<String>,
        release_tag: Option<String>,
        offline: bool,
        allow_http_plaintext: bool,
        connect_timeout_ms: u64,
        read_timeout_ms: u64,
    ) -> PyResult<Self> {
        let mut parsed = Vec::with_capacity(mirrors.len());
        for m in mirrors {
            parsed.push(CdnMirror::from_index_spec(&m).map_err(map_err)?);
        }
        let cfg = ArtifactRegistryConfig {
            mirrors: parsed,
            cache_dir: cache_dir
                .map(PathBuf::from)
                .unwrap_or_else(ArtifactRegistryConfig::default_cache_dir),
            release_tag,
            offline,
            allow_http_plaintext,
            connect_timeout_ms,
            read_timeout_ms,
        };
        Ok(Self {
            inner: ArtifactRegistry::new(cfg),
        })
    }

    #[staticmethod]
    #[pyo3(signature = (toml_path, cache_dir = None, offline = None, allow_http_plaintext = None))]
    pub fn from_toml(
        toml_path: String,
        cache_dir: Option<String>,
        offline: Option<bool>,
        allow_http_plaintext: Option<bool>,
    ) -> PyResult<Self> {
        let cfg = ParruEnvToml::load_from_path(Path::new(&toml_path)).map_err(map_err)?;
        let reg_cfg = ArtifactRegistryConfig {
            mirrors: cfg.cdn.mirrors,
            cache_dir: cache_dir
                .map(PathBuf::from)
                .or(cfg.cdn.cache_dir)
                .unwrap_or_else(ArtifactRegistryConfig::default_cache_dir),
            release_tag: cfg.cdn.release,
            offline: offline.unwrap_or(cfg.cdn.offline),
            allow_http_plaintext: allow_http_plaintext.unwrap_or(cfg.cdn.allow_http_plaintext),
            connect_timeout_ms: 10_000,
            read_timeout_ms: 60_000,
        };
        Ok(Self {
            inner: ArtifactRegistry::new(reg_cfg),
        })
    }

    #[getter]
    pub fn cache_dir(&self) -> String {
        self.inner.cache_dir().to_string_lossy().into_owned()
    }

    pub fn load_index(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let reg = self.inner.clone();
        let idx = py.detach(move || reg.load_index()).map_err(map_err)?;
        let d = PyDict::new(py);
        d.set_item("schema", idx.schema)?;
        d.set_item("release_tag", idx.release_tag)?;
        d.set_item("built_at_utc", idx.built_at_utc)?;
        d.set_item("compiler", idx.compiler)?;
        d.set_item("cpython_version", idx.cpython_version)?;
        d.set_item("numpy_version", idx.numpy_version)?;
        d.set_item("scipy_version", idx.scipy_version)?;
        d.set_item("default_variant", idx.default_variant)?;
        let arts = PyDict::new(py);
        for (k, a) in idx.artifacts {
            let ad = PyDict::new(py);
            ad.set_item("rel_path", a.rel_path)?;
            ad.set_item("asset_name", a.asset_name)?;
            ad.set_item("size_bytes", a.size_bytes)?;
            ad.set_item("sha256", a.sha256)?;
            ad.set_item("isa_extensions", a.isa_extensions)?;
            arts.set_item(k, ad)?;
        }
        d.set_item("artifacts", arts)?;
        let bundles = PyDict::new(py);
        for (variant, map) in idx.dylink_bundles {
            let vm = PyDict::new(py);
            for (bname, bmeta) in map {
                let bd = PyDict::new(py);
                bd.set_item("name", bmeta.name)?;
                bd.set_item("version", bmeta.version)?;
                bd.set_item("variant", bmeta.variant)?;
                bd.set_item("wasm_artifact", bmeta.wasm_artifact)?;
                bd.set_item("site_zip_artifact", bmeta.site_zip_artifact)?;
                bd.set_item("depends", bmeta.depends)?;
                bd.set_item("isa_extensions", bmeta.isa_extensions)?;
                bd.set_item("import_count", bmeta.import_count)?;
                bd.set_item("export_count", bmeta.export_count)?;
                vm.set_item(bname, bd)?;
            }
            bundles.set_item(variant, vm)?;
        }
        d.set_item("dylink_bundles", bundles)?;
        Ok(d.unbind())
    }

    pub fn fetch_artifact(&self, py: Python<'_>, key: String) -> PyResult<Py<PyDict>> {
        let reg = self.inner.clone();
        let art = py
            .detach(move || {
                let idx = reg.load_index()?;
                reg.fetch_artifact(&idx, &key)
            })
            .map_err(map_err)?;
        fetched_artifact_to_dict(py, &art)
    }

    pub fn fetch_core(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let reg = self.inner.clone();
        let core = py.detach(move || reg.fetch_core()).map_err(map_err)?;
        let d = PyDict::new(py);
        d.set_item("release_tag", core.release_tag)?;
        d.set_item(
            "cpython_dyn_wasm",
            fetched_artifact_to_dict(py, &core.cpython_dyn_wasm)?,
        )?;
        d.set_item(
            "stdlib_zip",
            fetched_artifact_to_dict(py, &core.stdlib_zip)?,
        )?;
        Ok(d.unbind())
    }

    #[pyo3(signature = (bundles = None, variant = "scalar", allow_scientific_v128 = false))]
    pub fn materialize_dylink_catalog(
        &self,
        py: Python<'_>,
        bundles: Option<Vec<String>>,
        variant: &str,
        allow_scientific_v128: bool,
    ) -> PyResult<Py<PyDict>> {
        let reg = self.inner.clone();
        let requested: Option<BTreeSet<String>> =
            bundles.map(|v| v.into_iter().collect::<BTreeSet<_>>());
        let var_owned = variant.to_owned();
        let policy = isa_policy(allow_scientific_v128);
        let (_cat, _manifest_path, report) = py
            .detach(move || reg.materialize_dylink_catalog(requested.as_ref(), &var_owned, policy))
            .map_err(map_err)?;
        let d = PyDict::new(py);
        d.set_item("release_tag", report.release_tag)?;
        d.set_item("variant", report.variant)?;
        d.set_item("requested_bundles", report.requested_bundles)?;
        d.set_item("materialized_bundles", report.materialized_bundles)?;
        d.set_item("cache_hits", report.cache_hits)?;
        d.set_item("downloads", report.downloads)?;
        d.set_item("downloaded_bytes", report.downloaded_bytes)?;
        d.set_item(
            "manifest_path",
            report.manifest_path.to_string_lossy().into_owned(),
        )?;
        let fetched = PyList::empty(py);
        for a in &report.fetched_artifacts {
            fetched.append(fetched_artifact_to_dict(py, a)?)?;
        }
        d.set_item("fetched_artifacts", fetched)?;
        Ok(d.unbind())
    }

    fn __repr__(&self) -> String {
        let kinds: Vec<&str> = self
            .inner
            .config()
            .mirrors
            .iter()
            .map(CdnMirror::kind_name)
            .collect();
        format!(
            "PyArtifactRegistry(mirrors={kinds:?}, cache_dir={:?}, offline={})",
            self.inner.cache_dir(),
            self.inner.config().offline,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn isa_policy_helper_maps_strict_and_opt_in() {
        assert!(!isa_policy(false).allow_scientific_v128);
        assert!(isa_policy(true).allow_scientific_v128);
    }

    #[test]
    fn parse_parru_toml_pyproject_uv_lock_and_pep723_via_pyo3() {
        Python::initialize();
        let tmp = TempDir::new().unwrap();
        let pp_path = tmp.path().join("pyproject.toml");
        fs::write(
            &pp_path,
            "[project]\nname = \"pydemo\"\nversion = \"0.1.0\"\nrequires-python = \">=3.15.3\"\ndependencies = [\"alpha>=1.0\"]\n",
        )
        .unwrap();
        let toml_path = tmp.path().join("parru.toml");
        fs::write(
            &toml_path,
            "schema = \"parru.env.v1\"\n[runtime]\nvariant = \"scalar\"\n[supply]\npackages = [\"alpha\"]\nbundles = [\"numpy\"]\n[envs.e1]\npackages = [\"alpha>=1.0\"]\n",
        )
        .unwrap();
        let lock_path = tmp.path().join("uv.lock");
        fs::write(
            &lock_path,
            "version = 1\n[[package]]\nname = \"alpha\"\nversion = \"1.2.0\"\nwheels = [{ url = \"https://x/alpha-1.2.0-py3-none-any.whl\", hash = \"sha256:abc\" }]\n",
        )
        .unwrap();

        Python::attach(|py| {
            let pp = parse_pyproject_toml(py, pp_path.to_string_lossy().into_owned()).unwrap();
            let pp_b = pp.bind(py);
            assert_eq!(
                pp_b.get_item("name")
                    .unwrap()
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "pydemo"
            );

            let cfg = parse_parru_toml(py, toml_path.to_string_lossy().into_owned()).unwrap();
            let cfg_b = cfg.bind(py);
            assert_eq!(
                cfg_b
                    .get_item("schema")
                    .unwrap()
                    .unwrap()
                    .extract::<Option<String>>()
                    .unwrap(),
                Some("parru.env.v1".to_owned())
            );

            let lock = parse_uv_lock(py, lock_path.to_string_lossy().into_owned()).unwrap();
            let lock_b = lock.bind(py);
            assert_eq!(
                lock_b
                    .get_item("version")
                    .unwrap()
                    .unwrap()
                    .extract::<Option<u32>>()
                    .unwrap(),
                Some(1)
            );

            let none_pep = parse_pep723_script(py, "x = 1\n".to_owned()).unwrap();
            assert!(none_pep.is_none());
            let some_pep = parse_pep723_script(
                py,
                "# /// script\n# requires-python = \">=3.15.3\"\n# dependencies = [\"alpha>=1.0\"]\n# ///\nprint(1)\n"
                    .to_owned(),
            )
            .unwrap()
            .expect("pep723 parsed");
            let deps: Vec<String> = some_pep
                .bind(py)
                .get_item("dependencies")
                .unwrap()
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(deps, vec!["alpha>=1.0"]);
        });
    }

    #[test]
    fn plan_runtime_supply_and_plan_env_subset_via_pyo3() {
        Python::initialize();
        let tmp = TempDir::new().unwrap();
        let toml_path = tmp.path().join("parru.toml");
        fs::write(
            &toml_path,
            r#"
schema = "parru.env.v1"
[runtime]
variant = "scalar"
[supply]
packages = ["alpha", "beta"]
bundles = ["numpy"]
[envs.a_only]
packages = ["alpha>=1.0"]
[envs.esc_v128]
packages = ["alpha>=1.0"]
allow-scientific-v128 = true
"#,
        )
        .unwrap();

        Python::attach(|py| {
            let sup =
                plan_runtime_supply(py, toml_path.to_string_lossy().into_owned(), false).unwrap();
            let bundles: Vec<String> = sup
                .bind(py)
                .get_item("bundles")
                .unwrap()
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(bundles, vec!["blas_lapack", "numpy"]);

            let d_alpha = PyDict::new(py);
            d_alpha.set_item("name", "alpha").unwrap();
            d_alpha.set_item("version", "1.5.0").unwrap();
            d_alpha
                .set_item("requires_dist", Vec::<String>::new())
                .unwrap();
            let d_beta = PyDict::new(py);
            d_beta.set_item("name", "beta").unwrap();
            // Omitted version defaults to "0".

            let plan = plan_env_subset(
                py,
                Some(toml_path.to_string_lossy().into_owned()),
                "a_only",
                Some(vec![d_alpha.clone(), d_beta]),
                Some(vec!["numpy".to_owned()]),
                None,
                None,
                None,
                None,
                false,
            )
            .unwrap();
            let pkgs: Vec<String> = plan
                .bind(py)
                .get_item("python_packages")
                .unwrap()
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(pkgs, vec!["alpha"]);

            // Tier-2 simd128 escalation fails closed across PyO3 boundary too.
            assert!(
                plan_env_subset(
                    py,
                    Some(toml_path.to_string_lossy().into_owned()),
                    "esc_v128",
                    Some(vec![d_alpha]),
                    Some(vec!["numpy".to_owned()]),
                    None,
                    None,
                    None,
                    None,
                    true,
                )
                .is_err()
            );

            // Missing 'name' key in distribution dict returns ParruNativeError.
            let bad_dist = PyDict::new(py);
            bad_dist.set_item("version", "1.0").unwrap();
            assert!(extract_dist_nodes(vec![bad_dist]).is_err());
        });
    }

    #[test]
    fn py_artifact_registry_from_specs_toml_and_local_fetch() {
        Python::initialize();
        let tmp = TempDir::new().unwrap();
        let mirror = tmp.path().join("mirror");
        let cache = tmp.path().join("cache");
        fs::create_dir_all(&mirror).unwrap();

        // Standard FIPS-180-4 SHA-256 test vectors: "" and "abc".
        let sha_empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let sha_abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        fs::write(mirror.join("cpython.wasm"), b"abc").unwrap();
        fs::write(mirror.join("stdlib.zip"), b"").unwrap();
        fs::write(mirror.join("blas.wasm"), b"abc").unwrap();

        let idx_json = format!(
            r#"{{
  "schema": "parru.release-index.v1",
  "release_tag": "v0.0.2-py",
  "cpython_version": "3.15.3",
  "default_variant": "scalar",
  "artifacts": {{
    "cpython-dyn": {{"rel_path": "cpython.wasm", "asset_name": "cpython.wasm", "size_bytes": 3, "sha256": "{sha_abc}"}},
    "stdlib": {{"rel_path": "stdlib.zip", "asset_name": "stdlib.zip", "size_bytes": 0, "sha256": "{sha_empty}"}},
    "blas-wasm": {{"rel_path": "blas.wasm", "asset_name": "blas.wasm", "size_bytes": 3, "sha256": "{sha_abc}"}}
  }},
  "dylink_bundles": {{
    "scalar": {{
      "blas_lapack": {{
        "name": "blas_lapack",
        "version": "0.3.29",
        "variant": "scalar",
        "wasm_artifact": "blas-wasm",
        "depends": [],
        "extensions": [],
        "isa_extensions": []
      }}
    }}
  }}
}}"#
        );
        fs::write(mirror.join("release-index.json"), idx_json).unwrap();

        // Invalid mirror spec fails closed.
        assert!(
            PyArtifactRegistry::new(vec!["".to_owned()], None, None, false, false, 1000, 1000)
                .is_err()
        );

        let reg = PyArtifactRegistry::new(
            vec![format!("file://{}", mirror.display())],
            Some(cache.to_string_lossy().into_owned()),
            None,
            false,
            false,
            1000,
            1000,
        )
        .unwrap();
        assert_eq!(reg.cache_dir(), cache.to_string_lossy());
        assert!(reg.__repr__().contains("local"));

        Python::attach(|py| {
            let loaded = reg.load_index(py).unwrap();
            assert_eq!(
                loaded
                    .bind(py)
                    .get_item("release_tag")
                    .unwrap()
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "v0.0.2-py"
            );
            let core = reg.fetch_core(py).unwrap();
            assert_eq!(
                core.bind(py)
                    .get_item("release_tag")
                    .unwrap()
                    .unwrap()
                    .extract::<String>()
                    .unwrap(),
                "v0.0.2-py"
            );
            let single = reg.fetch_artifact(py, "stdlib".to_owned()).unwrap();
            assert!(
                single
                    .bind(py)
                    .get_item("cache_hit")
                    .unwrap()
                    .unwrap()
                    .extract::<bool>()
                    .unwrap()
            );
            let cat = reg
                .materialize_dylink_catalog(
                    py,
                    Some(vec!["blas_lapack".to_owned()]),
                    "scalar",
                    false,
                )
                .unwrap();
            let mat: Vec<String> = cat
                .bind(py)
                .get_item("materialized_bundles")
                .unwrap()
                .unwrap()
                .extract()
                .unwrap();
            assert_eq!(mat, vec!["blas_lapack"]);
        });

        // from_toml construction works cleanly too.
        let toml_path = tmp.path().join("cdn.toml");
        fs::write(
            &toml_path,
            format!(
                "[cdn]\ncache-dir = \"{}\"\n[[cdn.mirrors]]\nkind = \"local\"\nroot = \"{}\"\n",
                cache.display(),
                mirror.display()
            ),
        )
        .unwrap();
        let reg2 = PyArtifactRegistry::from_toml(
            toml_path.to_string_lossy().into_owned(),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(reg2.cache_dir(), cache.to_string_lossy());
    }

    #[test]
    fn inspect_uv_venv_error_mapping_to_parru_native_error() {
        Python::initialize();
        let tmp = TempDir::new().unwrap();
        Python::attach(|py| {
            let err = inspect_uv_venv(
                py,
                tmp.path().join("missing").to_string_lossy().into_owned(),
            )
            .unwrap_err();
            assert!(err.is_instance_of::<ParruNativeError>(py));
        });
    }
}
