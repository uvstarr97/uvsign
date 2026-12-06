use alloy_primitives::{address, b256, Address, B256};

pub const NATIVE: Address = address!("EeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE");

/// `description` must match the feed's `description()`, so a wrong address fails closed.
#[derive(Debug, Clone, Copy)]
pub struct Feed {
    pub address: Address,
    pub description: &'static str,
    pub max_age_secs: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Token {
    pub address: Address,
    pub symbol: &'static str,
    pub decimals: u8,
    pub feed: Option<Feed>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Enforcers {
    pub floor: Address,
    pub floor_code: B256,
    pub cap: Address,
    pub cap_code: B256,
}

#[derive(Debug, Clone, Copy)]
pub struct Chain {
    pub id: u64,
    pub name: &'static str,
    pub native_symbol: &'static str,
    pub wnative: Address,
    /// `Address::ZERO` until UvRouter is deployed; every swap is refused until then.
    pub router: Address,
    pub router_source: &'static str,
    pub router_code: Option<B256>,
    pub enforcers: Option<Enforcers>,
    pub default_rpc: &'static str,
    pub native_feed: Option<Feed>,
    pub sequencer: Option<Address>,
    /// They keep the chain id as an immutable, so they differ per chain.
    pub df_code: [B256; 2],
    pub tokens: &'static [Token],
    pub default_burner_gas: u128,
    pub max_tip_wei: u128,
    pub max_base_fee_wei: u128,
    pub hot_fee_cap_wei: u128,
    /// OP-stack L1 data fee on top of gas, which a sweep must leave room for.
    pub sweep_reserve_wei: u128,
}

pub const SEQUENCER_GRACE_SECS: u64 = 3600;

pub mod df {
    use alloy_primitives::{address, b256, Address, B256};
    pub const DELEGATION_MANAGER: Address = address!("db9B1e94B5b69Df7e401DDbedE43491141047dB3");
    pub const STATELESS_DELEGATOR: Address = address!("63c0c19a282a1B52b07dD5a65b58948A07DAE32B");
    pub const ALLOWED_TARGETS: Address = address!("7F20f61b1f09b08D970938F6fa563634d65c4EeB");
    pub const ALLOWED_METHODS: Address = address!("2c21fD0Cb9DC8445CB3fb0DC5E7Bb0Aca01842B5");
    pub const ALLOWED_CALLDATA: Address = address!("c2b0d624c1c4319760C96503BA27C347F3260f55");
    pub const VALUE_LTE: Address = address!("92Bf12322527cAA612fd31a0e810472BBB106A8F");
    pub const TIMESTAMP: Address = address!("1046bb45C8d673d4ea75321280DB34899413c069");
    pub const LIMITED_CALLS: Address = address!("04658B29F6b82ed55274221a06Fc97D318E25416");
    pub const LOGICAL_OR: Address = address!("E1302607a3251AF54c3a6e69318d6aa07F5eB46c");

    pub const ENFORCERS: [(Address, &str, B256); 7] = [
        (ALLOWED_TARGETS, "AllowedTargetsEnforcer", b256!("70e128c26997cf42e91e128d24465d23f86e569fec044d304cefc93044f46600")),
        (ALLOWED_METHODS, "AllowedMethodsEnforcer", b256!("e249051b4b4239edfbefe4b8c6cae88c4bb5316b4abadc2c8c2519a022be215a")),
        (ALLOWED_CALLDATA, "AllowedCalldataEnforcer", b256!("26a87ea53c698e47fbea2566d50d18964062d0c74bd0baebc60316393461bf84")),
        (VALUE_LTE, "ValueLteEnforcer", b256!("825495cede463ecea97c3c6c2bee85d5a4645906e1f0498a9432b39f43cfad19")),
        (TIMESTAMP, "TimestampEnforcer", b256!("1da353833766081398664c131a50988f6f7190d6a1a974f497607b974705900c")),
        (LIMITED_CALLS, "LimitedCallsEnforcer", b256!("3a07a1b31d8f8f29cde4260f88fc5011e003e4bdbd519c8274fc7092d2356468")),
        (LOGICAL_OR, "LogicalOrWrapperEnforcer", b256!("f3cdb18c36df9b0e0d51a8f268efc109499273848e3697fb6543689c8cf62ab1")),
    ];
}

const fn feed(address: Address, description: &'static str, max_age_secs: u64) -> Option<Feed> {
    Some(Feed { address, description, max_age_secs })
}

const BASE_TOKENS: &[Token] = &[
    Token {
        address: address!("4200000000000000000000000000000000000006"),
        symbol: "WETH",
        decimals: 18,
        feed: feed(address!("71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70"), "ETH / USD", 3_000),
    },
    Token {
        address: address!("833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"),
        symbol: "USDC",
        decimals: 6,
        feed: feed(address!("7e860098F58bBFC8648a4311b374B1D669a2bc6B"), "USDC / USD", 88_200),
    },
    Token {
        address: address!("cbB7C0000aB88B473b1f5aFd9ef808440eed33Bf"),
        symbol: "cbBTC",
        decimals: 8,
        feed: feed(address!("07DA0E54543a844a80ABE69c8A12F22B3aA59f9D"), "cbBTC / USD", 3_000),
    },
    Token { address: address!("50c5725949A6F0c72E6C4a641F24049A917DB0Cb"), symbol: "DAI", decimals: 18, feed: None },
];

// Not vetted beyond description() and decimals; BNB has no feed.
const BSC_TOKENS: &[Token] = &[
    Token { address: address!("bb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c"), symbol: "WBNB", decimals: 18, feed: None },
    Token {
        address: address!("55d398326f99059fF775485246999027B3197955"),
        symbol: "USDT",
        decimals: 18,
        feed: feed(address!("B97Ad0E74fa7d920791E90258A6E2085088b4320"), "USDT / USD", 90_000),
    },
    Token {
        address: address!("8AC76a51cc950d9822D68b83fE1Ad97B32Cd580d"),
        symbol: "USDC",
        decimals: 18,
        feed: feed(address!("51597f405303C4377E36123cBc172b13269EA163"), "USDC / USD", 90_000),
    },
    Token {
        address: address!("7130d2A12B9BCbFAe4f2634d864A1Ee1Ce3Ead9c"),
        symbol: "BTCB",
        decimals: 18,
        feed: feed(address!("264990fbd0A4796A3E3d8E37C4d5F87a3aCa5Ebf"), "BTC / USD", 3_600),
    },
    Token {
        address: address!("2170Ed0880ac9A755fd29B2688956BD959F933F8"),
        symbol: "ETH",
        decimals: 18,
        feed: feed(address!("9ef1B8c0E4F7dc8bF5719Ea496883DC6401d5b2e"), "ETH / USD", 3_600),
    },
];

pub const BASE: Chain = Chain {
    id: 8453,
    name: "Base",
    native_symbol: "ETH",
    wnative: address!("4200000000000000000000000000000000000006"),
    router: address!("0Dc5Cf7AeD22AC4D0D03eC4f28227A1BCC571261"),
    router_source: "built in",
    router_code: Some(b256!("d02ce5e71244e2a3d7c0f039e7293d05957241e8adcfca1e5d3274953ecc9350")),
    enforcers: Some(Enforcers {
        floor: address!("98ac73737236Ccf0ED7fFcc9cc351e784E5D8cE5"),
        floor_code: b256!("2e31e1f235a23c53062d613081a05864482ec3792be625ef4cfdcc6e862a4380"),
        cap: address!("6C805c7A51e975b7dBE5eAacEb51Bd3192334b6D"),
        cap_code: b256!("3cf0d196578f80ad9bc55a4e1435b398f34e28fd4fea3393aeba7e94c0f04210"),
    }),
    default_rpc: "https://mainnet.base.org",
    native_feed: feed(address!("71041dddad3595F9CEd3DcCFBe3D1F4b0a16Bb70"), "ETH / USD", 3_000),
    sequencer: Some(address!("BCF85224fc0756B9Fa45aA7892530B47e10b6433")),
    df_code: [
        b256!("7c4661fe830df0bb9354f85a6a478882e436b7a234a0cf1f8206ce6753925670"),
        b256!("6af675ac126c441bec5d5013da3331a52e7465fc0d5a662a8708a9f33ce497ba"),
    ],
    tokens: BASE_TOKENS,
    default_burner_gas: 2_000_000_000_000_000,
    max_tip_wei: 500_000_000,
    max_base_fee_wei: 50_000_000_000,
    hot_fee_cap_wei: 1_000_000_000_000_000,
    sweep_reserve_wei: 20_000_000_000_000,
};

pub const BSC: Chain = Chain {
    id: 56,
    name: "BNB Chain",
    native_symbol: "BNB",
    wnative: address!("bb4CdB9CBd36B01bD1cBaEBF2De08d9173bc095c"),
    router: Address::ZERO,
    router_source: "built in",
    router_code: None,
    enforcers: None,
    default_rpc: "https://bsc-dataseed.bnbchain.org",
    native_feed: None,
    sequencer: None,
    df_code: [
        b256!("0029019e237c175ee74871f3d4eab85c196e4ee826c7578bbb4ae054d62d17c6"),
        b256!("2f40923fc79da9330c663341d8a52823ea02372b7da66175a0a9bfc76270d55f"),
    ],
    tokens: BSC_TOKENS,
    default_burner_gas: 5_000_000_000_000_000,
    max_tip_wei: 3_000_000_000,
    max_base_fee_wei: 50_000_000_000,
    hot_fee_cap_wei: 5_000_000_000_000_000,
    sweep_reserve_wei: 0,
};

pub const CHAINS: [Chain; 2] = [BASE, BSC];

pub fn chain(id: u64) -> Option<Chain> {
    CHAINS.iter().copied().find(|c| c.id == id)
}

impl Chain {
    pub fn df_pins(&self) -> Vec<(Address, &'static str, B256)> {
        let mut v =
            vec![(df::DELEGATION_MANAGER, "DelegationManager", self.df_code[0]), (df::STATELESS_DELEGATOR, "EIP7702StatelessDeleGator", self.df_code[1])];
        v.extend(df::ENFORCERS);
        if let Some(h) = self.router_code {
            v.push((self.router, "UvRouter", h));
        }
        if let Some(e) = self.enforcers {
            v.push((e.floor, "UvPriceFloorEnforcer", e.floor_code));
            v.push((e.cap, "UvSpendCapEnforcer", e.cap_code));
        }
        v
    }

    pub fn token(&self, a: Address) -> Option<&'static Token> {
        self.tokens.iter().find(|t| t.address == a)
    }

    pub fn token_by_symbol(&self, s: &str) -> Option<&'static Token> {
        self.tokens.iter().find(|t| t.symbol.eq_ignore_ascii_case(s))
    }

    pub fn feed_of(&self, a: Address) -> Option<Feed> {
        if a == NATIVE || a == self.wnative {
            return self.native_feed;
        }
        self.token(a).and_then(|t| t.feed)
    }

    pub fn label(&self, a: Address) -> String {
        if a == NATIVE {
            return self.native_symbol.to_string();
        }
        if a == self.router && !a.is_zero() {
            return format!("UvRouter ({a})");
        }
        match self.token(a) {
            Some(t) => format!("{} ({a})", t.symbol),
            None => a.to_string(),
        }
    }

    pub fn decimals(&self, a: Address) -> Option<u8> {
        if a == NATIVE {
            return Some(18);
        }
        self.token(a).map(|t| t.decimals)
    }
}
