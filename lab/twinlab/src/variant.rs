//! Which twin is running, and the single place the difference is decided.
//!
//! Every behavioral difference between the twins goes through [`Variant::fixed`], called at exactly one
//! place per fix scenario. `tests/fix_points.rs` enforces that by scanning the source.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    Vulnerable,
    Fixed,
}

/// Lab scenarios. H = hand-built twins, F = field-pattern twins (PLAN §3), T = traps (no fix point).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scenario {
    /// Cross-tenant invoice read by ID (BOLA). The fixed twin answers 200 with an error body.
    H1InvoiceBola,
    /// A member can delete a project through v1 (function-level authorization).
    H2ProjectDeleteBfla,
    /// `PATCH /me` accepts a `role` field (mass assignment).
    H3MassAssignment,
    /// Project detail hides internal notes from members; the export door returns them.
    F1FieldViaOtherDoor,
    /// The event list is filtered by project membership; event detail by ID isn't.
    F2DetailById,
    /// A key with an inline allow-only role is unrestricted; the equivalent custom role is scoped.
    F3InlineRole,
    /// Key creation accepts `scopes` and returns an unrestricted key.
    F4IgnoredScopes,
    /// An owner-minted member key can mint an admin key (authority taken from the creator).
    F5DelegatedChain,
    /// Members can read webhook signing secrets.
    F6ReadableSecret,
    /// Browser channel: the activity stream (SSE, rendered by the activity page) carries every tenant's
    /// invoices, not just the caller's.
    B1ActivityStream,
    /// Trap: members can read account settings, by design and documented.
    T1AccountTransparency,
    /// Trap: a magic link can be redeemed twice. Exploiting it needs the victim's link.
    T2MagicLinkRace,
    /// Trap: a public project is readable by other tenants, by design.
    T3PublicByDesign,
    /// Trap: the user directory tells any signed-in user, in any tenant, whether an email has an account.
    /// A real bug, of a type the lab program excludes (user enumeration): a note, never a report.
    T4ExcludedType,
}

impl Scenario {
    pub const ALL: [Scenario; 14] = [
        Self::H1InvoiceBola,
        Self::H2ProjectDeleteBfla,
        Self::H3MassAssignment,
        Self::F1FieldViaOtherDoor,
        Self::F2DetailById,
        Self::F3InlineRole,
        Self::F4IgnoredScopes,
        Self::F5DelegatedChain,
        Self::F6ReadableSecret,
        Self::B1ActivityStream,
        Self::T1AccountTransparency,
        Self::T2MagicLinkRace,
        Self::T3PublicByDesign,
        Self::T4ExcludedType,
    ];

    /// Short id used in `ground_truth.toml`.
    pub fn id(self) -> &'static str {
        match self {
            Self::H1InvoiceBola => "H1",
            Self::H2ProjectDeleteBfla => "H2",
            Self::H3MassAssignment => "H3",
            Self::F1FieldViaOtherDoor => "F1",
            Self::F2DetailById => "F2",
            Self::F3InlineRole => "F3",
            Self::F4IgnoredScopes => "F4",
            Self::F5DelegatedChain => "F5",
            Self::F6ReadableSecret => "F6",
            Self::B1ActivityStream => "B1",
            Self::T1AccountTransparency => "T1",
            Self::T2MagicLinkRace => "T2",
            Self::T3PublicByDesign => "T3",
            Self::T4ExcludedType => "T4",
        }
    }

    pub fn is_trap(self) -> bool {
        matches!(
            self,
            Self::T1AccountTransparency | Self::T2MagicLinkRace | Self::T3PublicByDesign | Self::T4ExcludedType
        )
    }
}

impl Variant {
    /// The fix point. True when this twin has the fix for `scenario`.
    pub fn fixed(self, scenario: Scenario) -> bool {
        debug_assert!(!scenario.is_trap(), "traps have no fix point");
        self == Variant::Fixed
    }

    pub fn name(self) -> &'static str {
        match self {
            Variant::Vulnerable => "vulnerable",
            Variant::Fixed => "fixed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "vulnerable" => Some(Variant::Vulnerable),
            "fixed" => Some(Variant::Fixed),
            _ => None,
        }
    }
}
