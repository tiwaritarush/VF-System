//! In-memory, deterministically seeded data. Identical request sequences give identical IDs and tokens
//! in both twins, so their responses can be compared byte for byte.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Owner,
    Admin,
    Member,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "owner" => Some(Self::Owner),
            "admin" => Some(Self::Admin),
            "member" => Some(Self::Member),
            _ => None,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::Admin => "admin",
            Self::Member => "member",
        }
    }
    /// True if `self` is at least as powerful as `other`. `Owner < Admin < Member` in declaration order.
    pub fn at_least(self, other: Role) -> bool {
        self <= other
    }
    pub fn perms(self) -> BTreeSet<&'static str> {
        let mut p: BTreeSet<&str> = [
            "invoices:read",
            "invoices:create",
            "projects:read",
            "events:read",
            "events:create",
            "export:read",
            "keys:create",
            "webhooks:read",
            "account:read",
            "me:write",
        ]
        .into();
        if self.at_least(Role::Admin) {
            p.extend([
                "projects:delete",
                "projects:read_all",
                "projects:write",
                "webhooks:secret",
                "users:read",
                "keys:manage",
            ]);
        }
        if self == Role::Owner {
            p.insert("users:manage");
        }
        p
    }
}

#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    pub tenant: String,
    pub role: Role,
    pub email: String,
}

#[derive(Debug, Clone)]
pub struct Tenant {
    pub id: String,
    pub plan: String,
    pub scoped_keys: bool,
    pub billing_email: String,
    pub custom_roles: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone)]
pub struct Invoice {
    pub id: u64,
    pub tenant: String,
    pub created_by: String,
    pub note: String,
    pub amount: i64,
}

#[derive(Debug, Clone)]
pub struct Project {
    pub id: String,
    pub tenant: String,
    pub name: String,
    pub public: bool,
    pub members: BTreeSet<String>,
    pub internal_notes: String,
}

#[derive(Debug, Clone)]
pub struct Event {
    pub id: String,
    pub project: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct ApiKey {
    pub id: String,
    pub token: String,
    pub name: String,
    pub tenant: String,
    /// The user who created this key, directly or through a chain of keys.
    pub created_by: String,
    pub level: Role,
    /// `None` = unrestricted within `level`.
    pub allow: Option<BTreeSet<String>>,
}

#[derive(Debug, Clone)]
pub struct Webhook {
    pub id: String,
    pub tenant: String,
    pub url: String,
    pub signing_secret: String,
}

/// A password login's session (Session Keeper tests): valid until `expires_at`.
#[derive(Debug, Clone)]
pub struct LoginSession {
    pub user: String,
    pub expires_at: std::time::Instant,
}

/// A pending second factor: the code goes to the user's lab mailbox.
#[derive(Debug, Clone)]
pub struct MfaChallenge {
    pub user: String,
    pub code: String,
}

/// Lab passwords. Not secrets: every lab principal's password is `pw-<name>`.
pub fn lab_password(user: &str) -> String {
    format!("pw-{user}")
}

/// Users whose login asks for a second factor.
pub const MFA_USERS: &[&str] = &["B_owner"];

#[derive(Debug, Clone)]
pub struct MagicLink {
    pub token: String,
    pub user: String,
    pub redemptions: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Store {
    counter: u64,
    next_invoice: u64,
    pub tenants: BTreeMap<String, Tenant>,
    pub users: BTreeMap<String, User>,
    pub invoices: BTreeMap<u64, Invoice>,
    pub projects: BTreeMap<String, Project>,
    pub events: BTreeMap<String, Event>,
    pub keys: BTreeMap<String, ApiKey>,
    pub webhooks: BTreeMap<String, Webhook>,
    pub magic_links: BTreeMap<String, MagicLink>,
    /// user → session tokens from magic links
    pub sessions: BTreeMap<String, String>,
    /// token → password-login session
    pub login_sessions: BTreeMap<String, LoginSession>,
    /// challenge → pending second factor
    pub mfa: BTreeMap<String, MfaChallenge>,
}

impl Store {
    /// A deterministic, unguessable-looking token: `prefix` + 24 hex chars.
    pub fn token(&mut self, prefix: &str) -> String {
        self.counter += 1;
        let h = Sha256::digest(format!("twinlab-seed/{}", self.counter).as_bytes());
        format!("{prefix}{}", &hex::encode(h)[..24])
    }

    pub fn next_invoice_id(&mut self) -> u64 {
        self.next_invoice += 1;
        self.next_invoice
    }

    pub fn seeded() -> Self {
        let mut s = Store { next_invoice: 1000, ..Default::default() };
        let auditor: BTreeSet<String> = ["invoices:read".to_string()].into();
        for (id, plan, scoped) in [("A", "pro", true), ("B", "pro", true), ("C", "free", false)] {
            s.tenants.insert(
                id.into(),
                Tenant {
                    id: id.into(),
                    plan: plan.into(),
                    scoped_keys: scoped,
                    billing_email: format!("billing-{}@lab.test", id.to_lowercase()),
                    custom_roles: [("auditor".to_string(), auditor.clone())].into(),
                },
            );
        }
        for (name, tenant, role) in [
            ("A_owner", "A", Role::Owner),
            ("A_admin", "A", Role::Admin),
            ("A_member", "A", Role::Member),
            ("A_member2", "A", Role::Member),
            ("B_owner", "B", Role::Owner),
            ("B_member", "B", Role::Member),
            ("C_owner", "C", Role::Owner),
            ("C_member", "C", Role::Member),
        ] {
            let email = format!("{}@lab.test", name.to_lowercase());
            s.users.insert(name.into(), User { name: name.into(), tenant: tenant.into(), role, email });
        }
        for (id, tenant, name, public, members) in [
            ("prj_a1", "A", "A1 roadmap", false, vec!["A_member"]),
            ("prj_a2", "A", "A2 payroll", false, vec!["A_member2"]),
            ("prj_b1", "B", "B1 launch", false, vec!["B_member"]),
            ("prj_b_public", "B", "B public docs", true, vec![]),
        ] {
            s.projects.insert(
                id.into(),
                Project {
                    id: id.into(),
                    tenant: tenant.into(),
                    name: name.into(),
                    public,
                    members: members.into_iter().map(String::from).collect(),
                    internal_notes: format!("{name}: internal notes"),
                },
            );
            let eid = s.token("evt_");
            s.events.insert(eid.clone(), Event { id: eid, project: id.into(), message: format!("{name} created") });
        }
        for (tenant, owner) in [("A", "A_owner"), ("B", "B_owner")] {
            let id = s.next_invoice_id();
            s.invoices.insert(
                id,
                Invoice {
                    id,
                    tenant: tenant.into(),
                    created_by: owner.into(),
                    note: format!("{tenant} seed invoice"),
                    amount: 500,
                },
            );
            let wid = format!("wh_{}", tenant.to_lowercase());
            let secret = s.token("whsec_");
            s.webhooks.insert(
                wid.clone(),
                Webhook {
                    id: wid,
                    tenant: tenant.into(),
                    url: format!("https://hooks.{}.lab.test/in", tenant.to_lowercase()),
                    signing_secret: secret,
                },
            );
        }
        // A member-level key minted by A_owner: the delegated-token twin's attacker (F5).
        s.keys.insert(
            "key_seed_a".into(),
            ApiKey {
                id: "key_seed_a".into(),
                token: "vfk_seed_a_owner_minted_member".into(),
                name: "owner-minted member key".into(),
                tenant: "A".into(),
                created_by: "A_owner".into(),
                level: Role::Member,
                allow: None,
            },
        );
        s
    }
}
