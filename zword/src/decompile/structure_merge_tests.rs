use super::*;
use crate::decompile::emit::Cond;

fn effect(value: u32) -> Node {
    Node::Stmt(Stmt::Effect {
        value,
        binds: Vec::new(),
    })
}

/// The copy of block 5's tail: seven effects and its exit, long enough
/// for each jump to save six lines.
fn tail_copy() -> Vec<Node> {
    let mut copy = vec![Node::Label(5)];
    copy.extend((1..=7).map(effect));
    copy.push(Node::Exit { block: 5 });
    copy
}

fn branch(block: u32, value: u32, then_: Vec<Node>) -> Node {
    Node::If {
        block,
        cond: Cond {
            value,
            negate: false,
        },
        then_,
        else_: Vec::new(),
    }
}

#[test]
fn repeated_tail_copies_become_jumps_to_the_least_nested_one() {
    let mut nodes = vec![
        Node::Label(0),
        branch(0, 10, tail_copy()),
        effect(20),
        branch(1, 11, tail_copy()),
        effect(21),
    ];
    nodes.extend(tail_copy());
    let mut used = vec![false; 8];
    let copied = vec![false; 8];
    let merged = merge_tails(&mut nodes, &mut used, &[false; 8], &copied);
    assert_eq!(merged, 2);
    assert!(used[5]);
    // The top-level copy is kept with its label; both arms jump to it.
    assert_eq!(
        nodes[1],
        branch(
            0,
            10,
            vec![Node::Goto {
                block: 0,
                target: 5
            }]
        )
    );
    assert_eq!(
        nodes[3],
        branch(
            1,
            11,
            vec![Node::Goto {
                block: 1,
                target: 5
            }]
        )
    );
    assert_eq!(&nodes[5..], &tail_copy()[..]);
}

#[test]
fn short_tails_and_copies_that_fall_through_stay() {
    let short = vec![Node::Label(5), effect(1), Node::Exit { block: 5 }];
    let mut nodes = vec![branch(0, 10, short.clone()), branch(1, 11, short.clone())];
    nodes.extend(short);
    let mut used = vec![false; 8];
    let before = nodes.clone();
    assert_eq!(
        merge_tails(&mut nodes, &mut used, &[false; 8], &[false; 8]),
        0
    );
    assert_eq!(nodes, before);
    // Without its exit the copy falls through: no jump may replace it.
    let open = vec![Node::Label(5), effect(1), effect(2), effect(3)];
    let mut nodes = vec![branch(0, 10, open.clone()), branch(1, 11, open)];
    assert_eq!(
        merge_tails(&mut nodes, &mut used, &[false; 8], &[false; 8]),
        0
    );
}

#[test]
fn arms_printed_as_one_condition_are_not_replaced() {
    // `if (a) T; if (b) T;` prints as `if (a || b) T;`.
    let mut nodes = vec![branch(0, 10, tail_copy()), branch(1, 11, tail_copy())];
    let mut used = vec![false; 8];
    assert_eq!(
        merge_tails(&mut nodes, &mut used, &[false; 8], &[false; 8]),
        0
    );
}

#[test]
fn jumps_to_the_following_label_become_else_arms() {
    // if (a) { X; goto L; } if (!b) goto L; Y; L: T
    let mut nodes = vec![
        branch(
            0,
            10,
            vec![
                effect(1),
                Node::Goto {
                    block: 0,
                    target: 5,
                },
            ],
        ),
        branch(
            1,
            11,
            vec![Node::Goto {
                block: 1,
                target: 5,
            }],
        ),
        effect(2),
        Node::Label(5),
        Node::Exit { block: 5 },
    ];
    let mut used = vec![false; 8];
    used[5] = true;
    assert_eq!(fold_forward_jumps(&mut nodes, &mut used, &[false; 8]), 2);
    // if (a) { X; } else { if (b) { Y; } } T, and L names nothing.
    let inner = Node::If {
        block: 1,
        cond: Cond {
            value: 11,
            negate: true,
        },
        then_: vec![effect(2)],
        else_: Vec::new(),
    };
    assert_eq!(
        nodes,
        vec![
            Node::If {
                block: 0,
                cond: Cond {
                    value: 10,
                    negate: false,
                },
                then_: vec![effect(1)],
                else_: vec![inner],
            },
            Node::Label(5),
            Node::Exit { block: 5 },
        ]
    );
    assert!(!used[5]);
    // A label an indirect jump may reach stays named.
    let mut nodes = vec![
        branch(
            1,
            11,
            vec![Node::Goto {
                block: 1,
                target: 5,
            }],
        ),
        effect(2),
        Node::Label(5),
        Node::Exit { block: 5 },
    ];
    used[5] = true;
    let mut kept = [false; 8];
    kept[5] = true;
    assert_eq!(fold_forward_jumps(&mut nodes, &mut used, &kept), 1);
    assert!(used[5]);
}

#[test]
fn a_jump_out_of_a_nested_arm_takes_the_rest_as_else() {
    // if (a) { X; if (c) goto L; Y; return; } R; L: T
    let mut nodes = vec![
        branch(
            0,
            10,
            vec![
                effect(1),
                branch(
                    1,
                    11,
                    vec![Node::Goto {
                        block: 1,
                        target: 5,
                    }],
                ),
                effect(2),
                Node::Exit { block: 2 },
            ],
        ),
        effect(3),
        Node::Label(5),
        Node::Exit { block: 5 },
    ];
    let mut used = vec![false; 8];
    used[5] = true;
    assert_eq!(fold_forward_jumps(&mut nodes, &mut used, &[false; 8]), 1);
    // if (a) { X; if (!c) { Y; return; } } else { R; } T
    let expected = Node::If {
        block: 0,
        cond: Cond {
            value: 10,
            negate: false,
        },
        then_: vec![
            effect(1),
            Node::If {
                block: 1,
                cond: Cond {
                    value: 11,
                    negate: true,
                },
                then_: vec![effect(2), Node::Exit { block: 2 }],
                else_: Vec::new(),
            },
        ],
        else_: vec![effect(3)],
    };
    assert_eq!(
        nodes,
        vec![expected, Node::Label(5), Node::Exit { block: 5 }]
    );
    assert!(!used[5]);
}

#[test]
fn a_tail_one_jump_reaches_moves_to_the_jump() {
    // if (a) { if (b) goto L; } return; L: Y; return;
    let mut nodes = vec![
        branch(
            0,
            10,
            vec![branch(
                1,
                11,
                vec![Node::Goto {
                    block: 1,
                    target: 5,
                }],
            )],
        ),
        Node::Exit { block: 0 },
        Node::Label(5),
        effect(2),
        Node::Exit { block: 5 },
    ];
    let mut used = vec![false; 8];
    used[5] = true;
    assert_eq!(fold_forward_jumps(&mut nodes, &mut used, &[false; 8]), 1);
    assert_eq!(
        nodes,
        vec![
            branch(
                0,
                10,
                vec![branch(
                    1,
                    11,
                    vec![Node::Label(5), effect(2), Node::Exit { block: 5 }]
                )]
            ),
            Node::Exit { block: 0 },
        ]
    );
    assert!(!used[5]);
}
