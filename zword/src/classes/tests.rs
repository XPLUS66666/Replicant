//! Tests of the class model helpers. The RTTI readers are tested on real
//! compiler output in `tests/classes.rs`.

use super::*;

fn class(name: &str, bases: &[(&str, bool)]) -> Class {
    Class {
        name: name.to_owned(),
        raw_name: None,
        demangled: true,
        source: Source::ItaniumRtti,
        type_info: None,
        kind: None,
        hierarchy: None,
        bases: bases
            .iter()
            .map(|&(base, virtual_base)| Base {
                name: base.to_owned(),
                class: None,
                offset: 0,
                virtual_base,
                public: true,
                direct: true,
                evidence: 0,
            })
            .collect(),
        bases_partial: false,
        vtables: Vec::new(),
        derived: Vec::new(),
        constructors: Vec::new(),
        destructors: Vec::new(),
        methods: Vec::new(),
    }
}

fn table(address: u64, class: usize, slots: &[u64]) -> Vtable {
    Vtable {
        address,
        class: Some(class),
        offset: 0,
        header: None,
        slots: slots.iter().map(|&s| SlotTarget::Code(s)).collect(),
        end: "non_code_word",
        source: Source::ItaniumRtti,
        stores: Vec::new(),
    }
}

fn model() -> ClassModel {
    let mut model = ClassModel {
        format: "elf".into(),
        architecture: "x86_64".into(),
        abi: Abi::Itanium,
        classes: vec![
            class("Animal", &[]),
            class("Dog", &[("Animal", false)]),
            class("Puppy", &[("Dog", false)]),
        ],
        vtables: vec![
            table(0x3000, 1, &[0x1010, 0x1020]),
            table(0x2000, 0, &[0x1000, 0x1020]),
            table(0x4000, 2, &[0x1030, 0x1020]),
        ],
        slot_functions: HashMap::new(),
        by_address: BTreeMap::new(),
        by_name: HashMap::new(),
        partial_reasons: Vec::new(),
        stores_read: false,
        base_only: 0,
        unsupported: None,
    };
    model.finish();
    model
}

#[test]
fn finish_links_bases_derived_tables_and_slots() {
    let model = model();
    let dog = model.class("Dog").unwrap();
    let animal = model.class("Animal").unwrap();
    assert_eq!(model.classes[dog].bases[0].class, Some(animal));
    assert_eq!(model.classes[animal].derived, vec![dog]);
    assert_eq!(model.descendants(animal, 10).len(), 2);
    // Sorted by address; each class has its table.
    assert_eq!(model.vtables[0].address, 0x2000);
    assert_eq!(model.vtable_of(dog, 0).unwrap().address, 0x3000);
    assert_eq!(model.slot_functions[&0x1020].len(), 3);
    assert_eq!(model.class_at(0x3008), Some(dog));
    assert_eq!(model.class_at(0x3010), None);
    assert_eq!(model.slot_name(0, 1), "Animal::slot_1");
}

#[test]
fn pointer_spellings_name_classes() {
    let model = model();
    let dog = model.class("Dog");
    for spelled in [
        "Dog*",
        "Dog const*",
        "struct Dog *",
        "const struct Dog *const volatile",
        "const Dog &",
        "Dog&&",
        "class Dog*",
    ] {
        assert_eq!(
            virtual_calls::pointee_class(spelled, &model),
            dog,
            "{spelled}"
        );
    }
    for spelled in ["Dog", "Dog**", "Dog*&", "Dog**x", "int*", "Cat*", "", "*"] {
        assert_eq!(
            virtual_calls::pointee_class(spelled, &model),
            None,
            "{spelled}"
        );
    }
}

#[test]
fn descendants_are_bounded_and_cycle_safe() {
    let mut model = model();
    // A hostile hierarchy that names itself as a base.
    model.classes[0].bases.push(Base {
        name: "Puppy".into(),
        class: None,
        offset: 0,
        virtual_base: false,
        public: true,
        direct: true,
        evidence: 0,
    });
    model.finish();
    let animal = model.class("Animal").unwrap();
    assert!(model.descendants(animal, 100).len() <= 3);
    assert_eq!(model.descendants(animal, 1).len(), 1);
}

/// P2-M16: linking derived classes and the constructors, destructors and
/// methods that symbols name does not rescan a list per entry.
#[test]
fn derived_and_member_lists_are_linked_without_rescanning() {
    const COUNT: usize = 3000;
    let mut classes = vec![class("Base", &[])];
    for index in 0..COUNT {
        // A base named twice is still one derived entry.
        classes.push(class(
            &format!("D{index}"),
            &[("Base", false), ("Base", false)],
        ));
    }
    let mut model = ClassModel {
        format: "elf".into(),
        architecture: "x86_64".into(),
        abi: Abi::Itanium,
        classes,
        vtables: Vec::new(),
        slot_functions: HashMap::new(),
        by_address: BTreeMap::new(),
        by_name: HashMap::new(),
        partial_reasons: Vec::new(),
        stores_read: false,
        base_only: 0,
        unsupported: None,
    };
    SCAN_WORK.with(|work| work.set(0));
    model.finish();
    model.finish();
    let work = SCAN_WORK.with(std::cell::Cell::get);
    assert_eq!(model.classes[0].derived, (1..=COUNT).collect::<Vec<_>>());
    assert!(work <= 16 * COUNT as u64, "{work} steps linking derived");

    let mut functions = Vec::new();
    for index in 0..COUNT as u64 {
        functions.push((0x1000 + index, "_ZN4BaseC1Ev".to_owned()));
        functions.push((0x10_0000 + index, "_ZN4BaseD1Ev".to_owned()));
        functions.push((0x20_0000 + index, "_ZN4Base3runEv".to_owned()));
    }
    // A symbol table may name one address twice.
    functions.push((0x1000, "_ZN4BaseC2Ev".to_owned()));
    functions.push((0x10_0000, "_ZN4BaseD2Ev".to_owned()));
    functions.push((0x20_0000, "_ZN4Base3runEv".to_owned()));
    let symbols = Symbols {
        data: HashMap::new(),
        imports: HashMap::new(),
        functions,
    };
    SCAN_WORK.with(|work| work.set(0));
    itanium::symbol_members(&symbols, &mut model);
    itanium::symbol_members(&symbols, &mut model);
    let work = SCAN_WORK.with(std::cell::Cell::get);
    let base = &model.classes[0];
    assert_eq!(base.constructors.len(), COUNT);
    assert_eq!(base.destructors.len(), COUNT);
    assert_eq!(base.methods.len(), COUNT);
    assert_eq!(base.constructors[0], (0x1000, Source::Symbol));
    assert_eq!(base.methods[1].0, 0x20_0001);
    assert!(work <= 64 * COUNT as u64, "{work} steps linking members");
}
