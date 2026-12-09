use super::*;

/// notepad.exe 0x1400029f4 (`_vsnwprintf`): spills, the options getter
/// call at +0x20, the arguments moved into place, the common routine call
/// at +0x40, the `-1` clamp.
const VSNWPRINTF: &[u8] = &[
    0x48, 0x89, 0x5c, 0x24, 0x08, // mov [rsp+8], rbx
    0x48, 0x89, 0x6c, 0x24, 0x10, // mov [rsp+0x10], rbp
    0x48, 0x89, 0x74, 0x24, 0x18, // mov [rsp+0x18], rsi
    0x57, // push rdi
    0x48, 0x83, 0xec, 0x30, // sub rsp, 0x30
    0x49, 0x8b, 0xd9, // mov rbx, r9
    0x49, 0x8b, 0xf8, // mov rdi, r8
    0x48, 0x8b, 0xf2, // mov rsi, rdx
    0x48, 0x8b, 0xe9, // mov rbp, rcx
    0xe8, 0xdb, 0xec, 0xff, 0xff, // call getter
    0x48, 0x89, 0x5c, 0x24, 0x28, // mov [rsp+0x28], rbx
    0x4c, 0x8b, 0xcf, // mov r9, rdi
    0x48, 0x83, 0x64, 0x24, 0x20, 0x00, // and qword [rsp+0x20], 0
    0x4c, 0x8b, 0xc6, // mov r8, rsi
    0x48, 0x8b, 0xd5, // mov rdx, rbp
    0x48, 0x8b, 0x08, // mov rcx, [rax]
    0x48, 0x83, 0xc9, 0x01, // or rcx, 1
    0xe8, 0x83, 0xfe, 0xff, 0xff, // call common
    0x48, 0x8b, 0x5c, 0x24, 0x40, // mov rbx, [rsp+0x40]
    0x83, 0xc9, 0xff, // or ecx, -1
    0x48, 0x8b, 0x6c, 0x24, 0x48, // mov rbp, [rsp+0x48]
    0x85, 0xc0, // test eax, eax
    0x48, 0x8b, 0x74, 0x24, 0x50, // mov rsi, [rsp+0x50]
    0x0f, 0x48, 0xc1, // cmovs eax, ecx
    0x48, 0x83, 0xc4, 0x30, // add rsp, 0x30
    0x5f, // pop rdi
    0xc3, // ret
];

fn body(bytes: &[u8]) -> Body {
    decode_body(0x1000, bytes, 0x1000, None).expect("a body")
}

#[test]
fn printf_wrapper_forwards_its_arguments() {
    let body = body(VSNWPRINTF);
    let calls: Vec<usize> = body
        .transfers
        .iter()
        .filter(|transfer| transfer.call)
        .map(|transfer| transfer.at)
        .collect();
    assert_eq!(calls.len(), 2);
    assert!(forwards_to_common(&body, calls[0], calls[1]));
}

#[test]
fn printf_wrapper_with_other_options_or_order_is_not_named() {
    // `or rcx, 2`: _CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR, another
    // wrapper of the same routine.
    let mut other = VSNWPRINTF.to_vec();
    let or = other
        .windows(4)
        .position(|w| w == [0x48, 0x83, 0xc9, 0x01])
        .unwrap();
    other[or + 3] = 0x02;
    let body_other = body(&other);
    let calls: Vec<usize> = body_other.transfers.iter().map(|t| t.at).collect();
    assert!(!forwards_to_common(&body_other, calls[0], calls[1]));
    // Buffer and count swapped (`mov rdx, rsi; mov r8, rbp`).
    let mut swapped = VSNWPRINTF.to_vec();
    let r8 = swapped
        .windows(3)
        .position(|w| w == [0x4c, 0x8b, 0xc6])
        .unwrap();
    swapped[r8..r8 + 3].copy_from_slice(&[0x4c, 0x8b, 0xc5]); // mov r8, rbp
    let rdx = swapped
        .windows(3)
        .position(|w| w == [0x48, 0x8b, 0xd5])
        .unwrap();
    swapped[rdx..rdx + 3].copy_from_slice(&[0x48, 0x8b, 0xd6]); // mov rdx, rsi
    let body_swapped = body(&swapped);
    let calls: Vec<usize> = body_swapped.transfers.iter().map(|t| t.at).collect();
    assert!(!forwards_to_common(&body_swapped, calls[0], calls[1]));
}

#[test]
fn bodies_end_after_the_last_forward_branch() {
    // notepad.exe 0x140001c24 (`_onexit`): a forward jne and jmp, two
    // calls, then the return.
    let bytes = [
        0x53, // push rbx
        0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
        0x48, 0x83, 0x3d, 0xae, 0x30, 0x03, 0x00, 0xff, // cmp qword [rip+..], -1
        0x48, 0x8b, 0xd9, // mov rbx, rcx
        0x75, 0x07, // jne +7
        0xe8, 0xbc, 0x0c, 0x00, 0x00, // call
        0xeb, 0x11, // jmp +0x11
        0x48, 0x8b, 0xd3, // mov rdx, rbx
        0x48, 0x8d, 0x0d, 0x98, 0x30, 0x03, 0x00, // lea rcx, [rip+..]
        0xe8, 0xff, 0x0c, 0x00, 0x00, // call
        0x33, 0xd2, // xor edx, edx
        0x85, 0xc0, // test eax, eax
        0x48, 0x0f, 0x44, 0xd3, // cmove rdx, rbx
        0x48, 0x8b, 0xc2, // mov rax, rdx
        0x48, 0x83, 0xc4, 0x20, // add rsp, 0x20
        0x5b, // pop rbx
        0xc3, // ret
        0xcc, 0xcc,
    ];
    let body = body(&bytes);
    assert_eq!(body.instructions.last().unwrap().code(), Code::Retnq);
    let calls = body.transfers.iter().filter(|t| t.call).count();
    assert_eq!((body.transfers.len(), calls), (2, 2));
    assert!(body.instructions.iter().any(|instruction| {
        instruction.code() == Code::Cmp_rm64_imm8 && instruction.immediate8to64() == -1
    }));
}

#[test]
fn private_ucrt_names_are_the_library_names() {
    assert_eq!(library_name("_o__crt_atexit"), "_crt_atexit");
    assert_eq!(library_name("_o_free"), "free");
    assert_eq!(library_name("_onexit"), "_onexit");
    assert_eq!(library_name("_o_"), "_o_");
}

/// shell32.dll 0x18019cad0, a scalar deleting destructor: the destructor
/// call, then `test bl, 1; je; mov edx, 0x38; mov rcx, rdi; call delete`.
const DELETING_DESTRUCTOR: &[u8] = &[
    0x48, 0x89, 0x5c, 0x24, 0x08, 0x57, 0x48, 0x83, 0xec, 0x20, 0x8b, 0xda, 0x48, 0x8b, 0xf9, 0xe8,
    0xf8, 0x22, 0x19, 0x00, 0xf6, 0xc3, 0x01, 0x74, 0x0d, 0xba, 0x38, 0x00, 0x00, 0x00, 0x48, 0x8b,
    0xcf, 0xe8, 0x22, 0x59, 0x05, 0x00, 0x48, 0x8b, 0x5c, 0x24, 0x30, 0x48, 0x8b, 0xc7, 0x48, 0x83,
    0xc4, 0x20, 0x5f, 0xc3,
];

#[test]
fn deleting_destructors_count_their_delete_call_only() {
    let base = 0x18019cad0;
    let body = decode_body(base, DELETING_DESTRUCTOR, base, None).unwrap();
    let mut callers = HashMap::new();
    delete_callers(std::slice::from_ref(&body), &mut callers);
    // The guarded call with the size, not the destructor call before it.
    assert_eq!(callers.len(), 1);
    assert_eq!(callers[&0x1801f2418], BTreeSet::from([base]));
    // A vector deleting destructor also tests bit 1: not counted.
    let mut vector = DELETING_DESTRUCTOR.to_vec();
    vector.splice(20..20, [0xf6, 0xc3, 0x02, 0x90, 0x90, 0x90, 0x90]);
    // Keep the branch and the calls' targets: the inserted bytes shift the
    // calls, whose rel32 targets are not checked here.
    let body = decode_body(base, &vector, base, None).unwrap();
    let mut callers = HashMap::new();
    delete_callers(std::slice::from_ref(&body), &mut callers);
    assert!(callers.is_empty());
}

#[test]
fn rules_declare_their_routines_parameters() {
    assert_eq!(parameters("msvc_atexit"), Some(1));
    assert_eq!(parameters("msvc_sized_delete"), Some(2));
    assert_eq!(parameters("ucrt_vsnprintf"), Some(4));
    assert_eq!(parameters("tracelogging_write_transfer"), Some(6));
    assert_eq!(parameters("gcc_crtstuff"), Some(0));
    assert_eq!(parameters("no_such_rule"), None);
}
