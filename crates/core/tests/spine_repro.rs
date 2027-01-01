//! Regression tests for the interpreter and instance-lifetime bugs found
//! while bringing up the Selium spine: nested-call `return` semantics, i64
//! shift operand types, bulk-memory instructions, per-invocation memory
//! sharing, and guest-native (call_indirect) dispatch staying in the
//! caller's instance.

use std::sync::atomic::{AtomicUsize, Ordering};

use wasmtiny::{
    FunctionType, NumType, ValType, WasmApplication, WasmValue,
    runtime::{HostCaller, HostFunc},
};

static HOST_CALLS: AtomicUsize = AtomicUsize::new(0);

/// Registers a host import that counts invocations and echoes a fixed i64.
struct CountingHostFunc {
    counter: &'static AtomicUsize,
}

impl HostFunc for CountingHostFunc {
    fn call(
        &self,
        _caller: &mut HostCaller<'_>,
        args: &[WasmValue],
    ) -> wasmtiny::runtime::Result<Vec<WasmValue>> {
        self.counter.fetch_add(1, Ordering::SeqCst);
        Ok(if args.len() == 2 {
            vec![WasmValue::I64(0)]
        } else {
            vec![]
        })
    }

    fn function_type(&self) -> Option<&FunctionType> {
        None
    }
}

/// Bulk-memory instructions validate and execute (rustc-emitted memcpy).
#[test]
fn bulk_memory_instructions_execute() {
    let wat = r#"
    (module
        (memory 1)
        (func (export "run") (result i32)
            ;; memory.fill: 4 bytes of 9 at address 0
            i32.const 0
            i32.const 9
            i32.const 4
            memory.fill
            ;; memory.copy: copy to address 8
            i32.const 8
            i32.const 0
            i32.const 4
            memory.copy
            ;; read back byte 8
            i32.const 8
            i32.load8_u))
    "#;
    let module = wat::parse_str(wat).expect("compile wat");

    let mut app = WasmApplication::new();
    let module_idx = app.load_module_from_memory(&module).expect("load module");
    app.instantiate(module_idx).expect("instantiate");

    let results = app.call_function(module_idx, "run", &[]).expect("run");
    assert_eq!(results, vec![WasmValue::I32(9)]);
}

/// `memory.copy` reads its source and writes its destination, and only the
/// destination needs to be writable. A read-only shared region with one
/// writable page is a legitimate source from either page, is a destination
/// only within its writable page, and traps otherwise. The interpreter never
/// asks whether a source can be written; the AOT path agrees with it. Selium
/// reads every table and topic view through such a copy, so a divergence
/// here traps every read-only viewer on the worker pool.
#[test]
fn memory_copy_reads_from_a_read_only_shared_region() {
    use wasmtiny::{
        RegionProt,
        aot::{AotExtern, AotInstance, AotLoader, AotStore},
    };
    use wasmtiny_aotc::{CompilerConfig, compile_artifact};

    /// A wasm page, the unit a region is mapped in.
    const PAGE_BYTES: usize = 64 * 1024;
    /// The 32-bit word the region is seeded with, little-endian: `0x0707_0707`.
    const SEEDED: i32 = 0x0707_0707;

    let wat = r#"
    (module
        (memory 1)
        (func (export "copy_from") (param i32 i32) (result i32)
            ;; copy `len` bytes from `src` to address 0, then read them back
            i32.const 0
            local.get 0
            local.get 1
            memory.copy
            i32.const 0
            i32.load)
        (func (export "copy_to") (param i32 i32)
            ;; copy `len` bytes from address 0 to `dst`
            local.get 0
            i32.const 0
            local.get 1
            memory.copy))
    "#;
    let module = wat::parse_str(wat).expect("compile wat");

    /// Checks the contract against one engine's view of the region: `base`
    /// is where the region is mapped, and `base + PAGE_BYTES` its writable
    /// page.
    fn assert_contract(
        base: u32,
        copy_from: &dyn Fn(i32, i32) -> Result<Vec<WasmValue>, wasmtiny::WasmError>,
        copy_to: &dyn Fn(i32, i32) -> Result<Vec<WasmValue>, wasmtiny::WasmError>,
    ) {
        let word = |value: i32| vec![WasmValue::I32(value)];
        assert_eq!(
            copy_from(base as i32, 8).expect("a read-only page is a source"),
            word(SEEDED),
            "the bytes come through unchanged"
        );
        assert!(
            copy_to(base as i32, 8).is_err(),
            "the read-only page is no destination"
        );
        let writable = base + PAGE_BYTES as u32;
        copy_to(writable as i32, 8).expect("the writable page is a destination");
        assert_eq!(
            copy_from(writable as i32, 8).expect("the writable page is a source"),
            word(SEEDED),
            "what was copied in comes back out"
        );
    }

    // The interpreter: the oracle.
    {
        let mut app = WasmApplication::new();
        let idx = app.load_module_from_memory(&module).expect("load module");
        app.instantiate(idx).expect("instantiate");
        let page_bytes = u32::try_from(PAGE_BYTES).expect("page size fits u32");
        let region = app
            .allocate_shared_region_standalone(idx, 2 * page_bytes)
            .expect("allocate region");
        let base = app
            .attach_shared_region(
                idx,
                region,
                RegionProt::ReadOnly,
                Some(page_bytes..2 * page_bytes),
            )
            .expect("attach read-only with one writable page")
            * page_bytes;
        app.write_shared_region(idx, region, 0, &[7_u8; 8])
            .expect("host write into the region");
        let app = std::sync::Mutex::new(app);
        let copy_from = |src: i32, len: i32| {
            app.lock().expect("app").call_function(
                idx,
                "copy_from",
                &[WasmValue::I32(src), WasmValue::I32(len)],
            )
        };
        let copy_to = |dst: i32, len: i32| {
            app.lock().expect("app").call_function(
                idx,
                "copy_to",
                &[WasmValue::I32(dst), WasmValue::I32(len)],
            )
        };
        assert_contract(base, &copy_from, &copy_to);
    }

    // The AOT path: what a pooled guest runs on.
    {
        let artifact =
            compile_artifact(&module, &CompilerConfig::host()).expect("compile artifact");
        let loaded = AotLoader::new().load(&artifact).expect("load artifact");
        let store = AotStore::shared();
        let instance =
            AotInstance::instantiate(&store, &loaded, &[] as &[(String, String, AotExtern)])
                .expect("instantiate");
        let page_bytes = u32::try_from(PAGE_BYTES).expect("page size fits u32");
        let region = instance
            .shared_memory_registry()
            .lock()
            .allocate_region_standalone(2 * page_bytes)
            .expect("allocate region");
        let base = instance
            .attach_shared_region(
                region,
                RegionProt::ReadOnly,
                Some(page_bytes..2 * page_bytes),
            )
            .expect("attach read-only with one writable page")
            * page_bytes;
        instance
            .write_shared_region(region, 0, &[7_u8; 8])
            .expect("host write into the region");
        let instance = std::sync::Mutex::new(instance);
        let copy_from = |src: i32, len: i32| {
            instance
                .lock()
                .expect("instance")
                .invoke_export("copy_from", &[WasmValue::I32(src), WasmValue::I32(len)])
        };
        let copy_to = |dst: i32, len: i32| {
            instance
                .lock()
                .expect("instance")
                .invoke_export("copy_to", &[WasmValue::I32(dst), WasmValue::I32(len)])
        };
        assert_contract(base, &copy_from, &copy_to);
    }
}

/// A store into a read-only shared region traps outside the one writable
/// range and succeeds inside it, on both engines, while a load anywhere in
/// the region succeeds: the per-page protection a strong reader's cursor
/// page depends on. The interpreter enforces it with its write check, and
/// the AOT path with the page tables, each surfacing the same trap.
#[test]
fn a_store_outside_the_writable_range_traps_on_both_engines() {
    use wasmtiny::{
        RegionProt, TrapCode, WasmValue,
        aot::{AotExtern, AotInstance, AotLoader, AotStore},
        runtime::WasmError,
    };
    use wasmtiny_aotc::{CompilerConfig, compile_artifact};

    /// A wasm page, the unit a region is mapped in.
    const PAGE_BYTES: usize = 64 * 1024;

    let wat = r#"
    (module
        (memory 1)
        (func (export "store") (param i32 i32)
            (i32.store (local.get 0) (local.get 1)))
        (func (export "load") (param i32) (result i32)
            (i32.load (local.get 0))))
    "#;
    let module = wat::parse_str(wat).expect("compile wat");

    fn traps_out_of_bounds(result: Result<(), WasmError>) -> bool {
        matches!(result, Err(WasmError::Trap(TrapCode::MemoryOutOfBounds)))
    }

    /// The contract against one engine: `base` is where the region is
    /// mapped and `base + PAGE_BYTES` its one writable page.
    fn assert_contract(
        base: i32,
        store: &dyn Fn(i32, i32) -> Result<(), WasmError>,
        load: &dyn Fn(i32) -> Result<i32, WasmError>,
    ) {
        for offset in [0_i32, 8, PAGE_BYTES as i32 / 2, PAGE_BYTES as i32 - 4] {
            assert!(
                traps_out_of_bounds(store(base + offset, 1)),
                "a store into the read-only page at +{offset} traps"
            );
        }
        assert_eq!(
            load(base).expect("a load from the read-only page succeeds"),
            0
        );
        store(base + PAGE_BYTES as i32, 7).expect("a store into the writable page succeeds");
        assert_eq!(load(base + PAGE_BYTES as i32).expect("load"), 7);
        store(base + 2 * PAGE_BYTES as i32 - 4, 9).expect("the writable page's last word");
        assert_eq!(load(base + 2 * PAGE_BYTES as i32 - 4).expect("load"), 9);
    }

    // The interpreter: the oracle.
    {
        let mut app = WasmApplication::new();
        let idx = app.load_module_from_memory(&module).expect("load module");
        app.instantiate(idx).expect("instantiate");
        let page_bytes = u32::try_from(PAGE_BYTES).expect("page size fits u32");
        let region = app
            .allocate_shared_region_standalone(idx, 2 * page_bytes)
            .expect("allocate region");
        let base = app
            .attach_shared_region(
                idx,
                region,
                RegionProt::ReadOnly,
                Some(page_bytes..2 * page_bytes),
            )
            .expect("attach read-only with one writable page")
            * page_bytes;
        let app = std::sync::Mutex::new(app);
        let store = |address: i32, value: i32| {
            app.lock()
                .expect("app")
                .call_function(
                    idx,
                    "store",
                    &[WasmValue::I32(address), WasmValue::I32(value)],
                )
                .map(|_| ())
        };
        let load = |address: i32| {
            app.lock()
                .expect("app")
                .call_function(idx, "load", &[WasmValue::I32(address)])
                .and_then(|results| match results.as_slice() {
                    [WasmValue::I32(value)] => Ok(*value),
                    other => Err(WasmError::Runtime(format!("one i32, not {other:?}"))),
                })
        };
        assert_contract(base as i32, &store, &load);
    }

    // The AOT path: what a pooled guest runs on.
    {
        let artifact =
            compile_artifact(&module, &CompilerConfig::host()).expect("compile artifact");
        let loaded = AotLoader::new().load(&artifact).expect("load artifact");
        let store_engine = AotStore::shared();
        let instance = AotInstance::instantiate(
            &store_engine,
            &loaded,
            &[] as &[(String, String, AotExtern)],
        )
        .expect("instantiate");
        let page_bytes = u32::try_from(PAGE_BYTES).expect("page size fits u32");
        let region = instance
            .shared_memory_registry()
            .lock()
            .allocate_region_standalone(2 * page_bytes)
            .expect("allocate region");
        let base = instance
            .attach_shared_region(
                region,
                RegionProt::ReadOnly,
                Some(page_bytes..2 * page_bytes),
            )
            .expect("attach read-only with one writable page")
            * page_bytes;
        let instance = std::sync::Mutex::new(instance);
        let store = |address: i32, value: i32| {
            instance
                .lock()
                .expect("instance")
                .invoke_export("store", &[WasmValue::I32(address), WasmValue::I32(value)])
                .map(|_| ())
        };
        let load = |address: i32| {
            instance
                .lock()
                .expect("instance")
                .invoke_export("load", &[WasmValue::I32(address)])
                .and_then(|results| match results.as_slice() {
                    [WasmValue::I32(value)] => Ok(*value),
                    other => Err(WasmError::Runtime(format!("one i32, not {other:?}"))),
                })
        };
        assert_contract(base as i32, &store, &load);
    }
}

/// A module that calls a host import through a direct import call and via
/// `call_indirect` through a funcref table, then returns from a nested call.
#[test]
fn hostcalls_and_guest_natives_share_one_instance() {
    let wat = r#"
    (module
        (import "env" "host" (func $host (param i32 i32) (result i64)))
        (memory 1)
        (table 1 funcref)
        (elem (i32.const 0) $nested)
        (func $nested (result i32)
            i32.const 41
            return)
        (func (export "run") (result i32)
            ;; direct import call: host(0, 0), result dropped
            i32.const 0
            i32.const 0
            call $host
            drop
            ;; guest-native call through the table: $nested()
            i32.const 0
            call_indirect (type 0)
            ;; nested call returning a value, then add 1
            i32.const 1
            i32.add)
        (type $v_i (func (result i32))))
    "#;
    let module = wat::parse_str(wat).expect("compile wat");

    let mut app = WasmApplication::new();
    let module_idx = app.load_module_from_memory(&module).expect("load module");
    app.register_host_function(
        module_idx,
        "env",
        "host",
        Box::new(CountingHostFunc {
            counter: &HOST_CALLS,
        }),
        FunctionType::new(
            vec![ValType::Num(NumType::I32), ValType::Num(NumType::I32)],
            vec![ValType::Num(NumType::I64)],
        ),
    )
    .expect("register host import");
    app.instantiate(module_idx).expect("instantiate");

    HOST_CALLS.store(0, Ordering::SeqCst);
    let results = app.call_function(module_idx, "run", &[]).expect("call run");

    // call_indirect reached $nested in the caller's instance (fresh-instance
    // dispatch would lose shared memory state); `return` resumed the caller.
    assert_eq!(results, vec![WasmValue::I32(42)]);
    assert_eq!(HOST_CALLS.load(Ordering::SeqCst), 1);
}

/// i64 shifts take the shift count as an i64 operand.
#[test]
fn i64_shifts_accept_i64_count() {
    let wat = r#"
    (module
        (func (export "run") (result i64)
            i64.const 32
            i64.const 2
            i64.shr_u))
    "#;
    let module = wat::parse_str(wat).expect("compile wat");

    let mut app = WasmApplication::new();
    let module_idx = app.load_module_from_memory(&module).expect("load module");
    app.instantiate(module_idx).expect("instantiate");

    let results = app.call_function(module_idx, "run", &[]).expect("run");
    assert_eq!(results, vec![WasmValue::I64(8)]);
}

/// `memory.grow` inside one invocation must remain visible to the next.
#[test]
fn memory_growth_persists_across_invocations() {
    let wat = r#"
    (module
        (memory 1)
        (func (export "grow_and_write") (result i32)
            ;; grow by 1 page, then write a byte into the new page
            i32.const 1
            memory.grow
            drop
            i32.const 65540
            i32.const 7
            i32.store8
            i32.const 0)
        (func (export "read") (result i32)
            i32.const 65540
            i32.load8_u))
    "#;
    let module = wat::parse_str(wat).expect("compile wat");

    let mut app = WasmApplication::new();
    let module_idx = app.load_module_from_memory(&module).expect("load module");
    app.instantiate(module_idx).expect("instantiate");

    let grown = app
        .call_function(module_idx, "grow_and_write", &[])
        .expect("grow and write");
    assert_eq!(grown, vec![WasmValue::I32(0)]);

    // A separate invocation of the same module must see both the growth and
    // the data written by the earlier invocation.
    let read = app
        .call_function(module_idx, "read", &[])
        .expect("read back");
    assert_eq!(read, vec![WasmValue::I32(7)]);
}
