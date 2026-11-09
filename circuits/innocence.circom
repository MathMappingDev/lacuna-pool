pragma circom 2.1.6;

include "poseidon.circom";
include "bitify.circom";
include "comparators.circom";

// Proof of innocence: the spent note sits in an association set of allowed
// commitments. The transact circuit already proved it is in the pool. This
// circuit proves the same note (via its nullifier) is in the innocent set,
// without publishing the commitment.

template Hash2() {
    signal input left;
    signal input right;
    signal output out;

    component hasher = Poseidon(2);
    hasher.inputs[0] <== left;
    hasher.inputs[1] <== right;
    out <== hasher.out;
}

template Commitment() {
    signal input value;
    signal input npk;
    signal input blinding;
    signal input token;
    signal output out;

    component owner = Hash2();
    component left = Hash2();
    component root = Hash2();
    owner.left <== npk;
    owner.right <== blinding;
    left.left <== value;
    left.right <== token;
    root.left <== left.out;
    root.right <== owner.out;
    out <== root.out;
}

template Choose() {
    signal input whenZero;
    signal input whenOne;
    signal input bit;
    signal output out;

    bit * (bit - 1) === 0;
    out <== whenZero + bit * (whenOne - whenZero);
}

template MerkleLevel() {
    signal input node;
    signal input sibling;
    signal input index;
    signal output out;

    component left = Choose();
    component right = Choose();
    left.whenZero <== node;
    left.whenOne <== sibling;
    left.bit <== index;
    right.whenZero <== sibling;
    right.whenOne <== node;
    right.bit <== index;

    component hasher = Hash2();
    hasher.left <== left.out;
    hasher.right <== right.out;
    out <== hasher.out;
}

template Merkle(levels) {
    signal input leaf;
    signal input siblings[levels];
    signal input indices[levels];
    signal output root;

    component level[levels];
    signal nodes[levels + 1];
    nodes[0] <== leaf;

    for (var i = 0; i < levels; i++) {
        level[i] = MerkleLevel();
        level[i].node <== nodes[i];
        level[i].sibling <== siblings[i];
        level[i].index <== indices[i];
        nodes[i + 1] <== level[i].out;
    }

    root <== nodes[levels];
}

template Range128() {
    signal input in;
    component bits = Num2Bits(128);
    bits.in <== in;
}

template Innocence(levels) {
    signal input innocenceRoot;
    signal input nullifier;

    signal input value;
    signal input npk;
    signal input blinding;
    signal input token;
    signal input spendingKey;
    signal input siblings[levels];
    signal input indices[levels];

    component range = Range128();
    range.in <== value;

    component npkCheck = Hash2();
    npkCheck.left <== spendingKey;
    npkCheck.right <== 1;
    npk === npkCheck.out;

    component commitment = Commitment();
    commitment.value <== value;
    commitment.npk <== npk;
    commitment.blinding <== blinding;
    commitment.token <== token;

    component computedNullifier = Hash2();
    computedNullifier.left <== spendingKey;
    computedNullifier.right <== commitment.out;
    nullifier === computedNullifier.out;

    component merkle = Merkle(levels);
    merkle.leaf <== commitment.out;
    for (var level = 0; level < levels; level++) {
        merkle.siblings[level] <== siblings[level];
        merkle.indices[level] <== indices[level];
    }
    innocenceRoot === merkle.root;
}

component main {public [innocenceRoot, nullifier]} = Innocence(16);
