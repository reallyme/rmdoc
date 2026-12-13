// SPDX-FileCopyrightText: 2026 ReallyMe Technologies Limited
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Independent HMAC-SHA256 answers over the RFC 9052 MAC_structure.
//! The public synthetic key is 32 octets of 0x0b; the payload is fixed in the test.

#[derive(Clone, Copy, PartialEq)]
pub(super) enum HeaderKind {
    Control,
    Wide,
    Integer,
    Critical,
    Unsorted,
}

pub(super) struct Vector {
    pub kind: HeaderKind,
    pub protected: &'static [u8],
    pub tag: &'static [u8; 32],
    pub preferred: bool,
}
pub(super) const VECTORS: &[Vector] = &[
    Vector {
        kind: HeaderKind::Control,
        protected: &hex_literal::hex!("a10105"),
        tag: &hex_literal::hex!("40c5f0cce167a58202418672748080cf647b02a8e577ad9c3a8010fe073b4cd8"),
        preferred: true,
    },
    Vector {
        kind: HeaderKind::Wide,
        protected: &hex_literal::hex!("a201051903e8d900184100"),
        tag: &hex_literal::hex!("d6786a7e32a095bfc48f9c9b0c9885f1bd1d2036d83f667830f144e62e6c213f"),
        preferred: false,
    },
    Vector {
        kind: HeaderKind::Wide,
        protected: &hex_literal::hex!("a201051903e8da000000184100"),
        tag: &hex_literal::hex!("5497146c42b6952cd0a611b12cef90591505148ca5def3819b092a3dc6d5b671"),
        preferred: false,
    },
    Vector {
        kind: HeaderKind::Wide,
        protected: &hex_literal::hex!("a201051903e8db00000000000000184100"),
        tag: &hex_literal::hex!("983fa64180732312a48cb84347633d65df863bc4295bb978f0d37f6272f5bf1b"),
        preferred: false,
    },
    Vector {
        kind: HeaderKind::Wide,
        protected: &hex_literal::hex!("a201051903e8fa3fc00000"),
        tag: &hex_literal::hex!("80f56e5ec0d1f0616b87899df3e71e97ddb8979ce8aa2c82d70b50805ea3acbc"),
        preferred: false,
    },
    Vector {
        kind: HeaderKind::Wide,
        protected: &hex_literal::hex!("a201051903e8fb3ff8000000000000"),
        tag: &hex_literal::hex!("44d1c7966e1a00d96bc0229a4eecd995abe521f600c9be2b58a185445928a008"),
        preferred: false,
    },
    Vector {
        kind: HeaderKind::Integer,
        protected: &hex_literal::hex!("a201051bfffffffffffffffff6"),
        tag: &hex_literal::hex!("4f9fcbbfcad9a55055ae4909b6f882a3f6787dba960447e990846d326e6e1718"),
        preferred: true,
    },
    Vector {
        kind: HeaderKind::Integer,
        protected: &hex_literal::hex!("a201053bfffffffffffffffff6"),
        tag: &hex_literal::hex!("268791231e5c86015cd9b56f972653c728e43eb3050cd642967cc95af02c4c4d"),
        preferred: true,
    },
    Vector {
        kind: HeaderKind::Critical,
        protected: &hex_literal::hex!("a20105028101"),
        tag: &hex_literal::hex!("0fddb0a4a13ed050086f214622c8a16cfac9af18bebcedaa0e6b33db386db2de"),
        preferred: true,
    },
    Vector {
        kind: HeaderKind::Unsorted,
        protected: &hex_literal::hex!("a21903e8f60105"),
        tag: &hex_literal::hex!("fdaf40aaf14d104338a954c85f836e1d5180a864f9c7ab6036c60f9b2620fd13"),
        preferred: true,
    },
];
