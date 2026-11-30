// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
//
// SPDX-License-Identifier: MIT OR Apache-2.0

// The upstream barrier emits an assembly comment with a readonly operand. It
// prevents optimizer removal but has no Rust-visible memory effects. Kani
// cannot execute that assembly; modeling only the barrier leaves the actual
// zeroization writes and owner destruction in every proof.
pub(crate) fn observe<T: ?Sized>(_value: &T) {}

#[kani::proof]
#[kani::unwind(5)]
#[kani::stub(zeroize::optimization_barrier, observe)]
fn zeroizing_owner_still_wipes_borrowed_storage() {
    use zeroize::{Zeroize, Zeroizing};

    const BYTES: usize = 4;
    struct BorrowedMaterial<'a>(&'a mut [u8; BYTES]);

    impl Zeroize for BorrowedMaterial<'_> {
        fn zeroize(&mut self) {
            self.0.zeroize();
        }
    }

    let mut bytes = kani::any::<[u8; BYTES]>();
    let original = bytes;
    {
        let _owner = Zeroizing::new(BorrowedMaterial(&mut bytes));
    }
    kani::assert(bytes == [0; BYTES], "owner destruction performs the wipe");
    kani::cover!(original != [0; BYTES], "nonzero material is erased");
}
