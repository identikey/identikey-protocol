//! `ikey group`: a client of `identikey-group-service-v1`.
//!
//! Every command that talks to a server can work on files instead: a
//! proposal is the profile's `Proposal` in deterministic CBOR, an exit is a
//! `Settled`, and a log is a `LogBundle`.

use std::{io::IsTerminal as _, path::PathBuf};

use anyhow::{Context as _, Result, anyhow, bail};
use clap::{Args, Subcommand};
use identikey_group::{
    Key, Member, Policy, Rule, Rules, State, Threshold, Verdict, build::Signer, entry::Entry, grant,
};
use identikey_group_client::{
    flow::{self, Change, Check, Client, Current, Inspected, Read, ReadOpts},
    independence::Report,
    model,
    store::{Home, Urls},
    transport::{Http, check_base},
    wire::{self, Proposal, ProposalView, Status},
};
use identikey_wallet::{BasicIdentity, Wallet};
use serde_json::{Map, Value, json};

type IkeyWallet = Wallet<BasicIdentity>;

const DEFAULT_TTL: u64 = 7 * 24 * 3600;

#[derive(Args)]
pub struct GroupArgs {
    /// Where the client keeps records and key sets (default: beside the wallet)
    #[arg(long, global = true, env = "IKEY_GROUP_HOME")]
    home: Option<PathBuf>,
    /// Registrar base URL
    #[arg(long, global = true, env = "IKEY_REGISTRAR")]
    registrar: Option<String>,
    /// Witness base URL
    #[arg(long, global = true, env = "IKEY_WITNESS")]
    witness: Option<String>,
    /// Operator id for the key sets (default: the witness key, base58)
    #[arg(long, global = true)]
    operator: Option<String>,
    /// One JSON object on stdout instead of text
    #[arg(long, global = true)]
    json: bool,
    /// Answer yes to the confirmation before a signature
    #[arg(long, global = true)]
    yes: bool,
    #[command(subcommand)]
    command: GroupCommand,
}

#[derive(Subcommand)]
enum GroupCommand {
    /// Found a group. No rule is assumed: --policy and --roster are required.
    Found(FoundArgs),
    /// Read, verify, and show a group, keeping the stored record
    Show(ReadArgs),
    /// Read and verify a group; exit status 2 unless the verdict is accept
    Verify(ReadArgs),
    /// Propose an entry on the verified tip
    #[command(subcommand)]
    Propose(ProposeCommand),
    /// Check a proposal, show what it does, and sign it with a wallet key
    Approve(ApproveArgs),
    /// Submit a proposal file to the registrar
    Submit {
        xid: String,
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// Have the witness settle an approved proposal, and deliver it
    Settle {
        xid: String,
        /// Entry hash (base58) of a proposal at the registrar
        entry: Option<String>,
        #[arg(long = "in")]
        input: Option<PathBuf>,
    },
    /// Add a key from your wallet to a seat (the added key signs the entry)
    AddKey(AddKeyArgs),
    /// Settle an approved witness replacement with the group's exit key
    Exit(ExitArgs),
    /// Deliver a settled entry file to the registrar and the witness
    Deliver {
        xid: String,
        #[arg(long = "in")]
        input: PathBuf,
    },
    /// Can the policy rule be met with keys the witness's operator does not hold?
    Independence(IndependenceArgs),
    /// The key sets of the independence test
    #[command(subcommand)]
    Keys(KeysCommand),
}

#[derive(Args)]
struct FoundArgs {
    /// The policy rule, K/ROLE (K a number, majority, or all)
    #[arg(long)]
    policy: String,
    /// The roster rule, K/ROLE
    #[arg(long)]
    roster: String,
    /// The delegate rule, K/ROLE (absent: no delegation)
    #[arg(long)]
    delegate: Option<String>,
    /// The revoke rule, K/ROLE (absent: no revocation)
    #[arg(long)]
    revoke: Option<String>,
    /// A member, XID:ROLE[,ROLE]:KEY[,KEY]; a KEY is base58 or @identity
    #[arg(long = "member", required = true)]
    members: Vec<String>,
    /// The witness key (default: the first key the witness's service names)
    #[arg(long)]
    witness_key: Option<String>,
    /// The exit key, base58 or @identity
    #[arg(long, conflicts_with = "no_exit", required_unless_present = "no_exit")]
    exit_key: Option<String>,
    /// Found with no exit key
    #[arg(long)]
    no_exit: bool,
    /// The proposing identity (its key must be on the roster)
    #[arg(long = "as")]
    signer: String,
    /// Other wallet identities on the roster that sign now
    #[arg(long)]
    sign_with: Vec<String>,
    /// Write the founding proposal to a file instead of a registrar
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Args, Clone)]
struct ReadArgs {
    xid: String,
    /// Verify this bundle file instead of fetching from the registrar
    #[arg(long)]
    bundle: Option<PathBuf>,
    /// Start a newcomer's record from this tip, SEQ:ENTRY
    #[arg(long)]
    trust_tip: Option<String>,
    /// Do not ask the witness for a head
    #[arg(long)]
    no_fresh: bool,
    /// On tip-rollback, do not deliver the kept entries to the registrar
    #[arg(long)]
    no_repair: bool,
    /// Do not ask the witness which keys its operator holds
    #[arg(long)]
    no_custody: bool,
}

#[derive(Args)]
struct ProposeOpts {
    xid: String,
    /// The proposing identity
    #[arg(long = "as")]
    signer: Option<String>,
    /// The proposer's key when it is not in the wallet (writes --out only)
    #[arg(long)]
    actor: Option<String>,
    /// Other wallet identities that sign now
    #[arg(long)]
    sign_with: Vec<String>,
    /// Expiry, Unix seconds
    #[arg(long, conflicts_with = "ttl")]
    exp: Option<u64>,
    /// Expiry, seconds from now (default seven days)
    #[arg(long)]
    ttl: Option<u64>,
    /// Write the proposal to a file instead of the registrar
    #[arg(long)]
    out: Option<PathBuf>,
    /// Do not settle when the proposal is already approved
    #[arg(long)]
    no_settle: bool,
}

#[derive(Subcommand)]
enum ProposeCommand {
    /// Set or drop members
    Roster {
        #[command(flatten)]
        opts: ProposeOpts,
        /// A member to set, XID:ROLE[,ROLE]:KEY[,KEY]
        #[arg(long)]
        set: Vec<String>,
        /// A member XID to drop
        #[arg(long)]
        drop: Vec<String>,
    },
    /// Replace the policy: rules, witness, exit key
    Policy {
        #[command(flatten)]
        opts: ProposeOpts,
        #[arg(long = "policy")]
        policy_rule: Option<String>,
        #[arg(long = "roster")]
        roster_rule: Option<String>,
        #[arg(long = "delegate", conflicts_with = "no_delegate")]
        delegate_rule: Option<String>,
        #[arg(long)]
        no_delegate: bool,
        #[arg(long = "revoke", conflicts_with = "no_revoke")]
        revoke_rule: Option<String>,
        #[arg(long)]
        no_revoke: bool,
        #[arg(long)]
        witness_key: Option<String>,
        #[arg(long, conflicts_with = "no_exit")]
        exit_key: Option<String>,
        #[arg(long)]
        no_exit: bool,
        /// Keep only these standing grants (default: keep all)
        #[arg(long, conflicts_with = "void_grants")]
        keep: Vec<String>,
        /// Keep no standing grant
        #[arg(long)]
        void_grants: bool,
    },
    /// Delegate a grant: its body file, or its digest
    Grant {
        #[command(flatten)]
        opts: ProposeOpts,
        #[arg(long, conflicts_with = "digest", required_unless_present = "digest")]
        body: Option<PathBuf>,
        #[arg(long)]
        digest: Option<String>,
    },
    /// Revoke a standing grant
    Revoke {
        #[command(flatten)]
        opts: ProposeOpts,
        #[arg(long, conflicts_with = "digest", required_unless_present = "digest")]
        body: Option<PathBuf>,
        #[arg(long)]
        digest: Option<String>,
    },
}

#[derive(Args)]
struct ApproveArgs {
    xid: String,
    /// Entry hash (base58) of a proposal at the registrar
    entry: Option<String>,
    /// A proposal file
    #[arg(long = "in", conflicts_with = "entry")]
    input: Option<PathBuf>,
    /// Where to write the signed proposal (default: --in)
    #[arg(long)]
    out: Option<PathBuf>,
    /// The identity that signs
    #[arg(long = "as")]
    signer: String,
    /// Do not settle when the signature makes the proposal approved
    #[arg(long)]
    no_settle: bool,
}

#[derive(Args)]
struct AddKeyArgs {
    /// The seat (member XID, base58)
    #[arg(long)]
    member: String,
    /// The wallet identity whose key is added; it signs the entry
    #[arg(long)]
    key: String,
    /// You state that this key is outside the witness operator's hands
    #[arg(long)]
    outside: bool,
    #[command(flatten)]
    opts: ProposeOpts,
}

#[derive(Args)]
struct ExitArgs {
    xid: String,
    /// Entry hash (base58) of the approved replacement at the registrar
    entry: Option<String>,
    #[arg(long = "in", conflicts_with = "entry")]
    input: Option<PathBuf>,
    /// The wallet identity that holds the exit key
    #[arg(long = "with")]
    exit_identity: String,
    /// Also write the settled entry to a file
    #[arg(long)]
    out: Option<PathBuf>,
}

#[derive(Args)]
struct IndependenceArgs {
    xid: String,
    /// Test the state a registrar proposal would give
    #[arg(long, conflicts_with = "input")]
    entry: Option<String>,
    /// Test the state a proposal file would give
    #[arg(long = "in")]
    input: Option<PathBuf>,
    #[arg(long)]
    no_custody: bool,
}

#[derive(Subcommand)]
enum KeysCommand {
    /// Show the three sets for --operator
    List,
    /// Say the operator holds these keys (H)
    Held { keys: Vec<String> },
    /// Take keys out of H. Only your explicit act removes a key from H.
    Unheld { keys: Vec<String> },
    /// Say a key of a wallet identity is yours and outside the operator (O)
    Own { identity: String },
    /// Take a key out of O
    Disown { key: String },
    /// Record another member's word that a key is outside (V)
    Vouch {
        key: String,
        #[arg(long)]
        word_of: String,
    },
    /// Take a key out of V
    Unvouch { key: String },
}

// ---------------------------------------------------------------------------

/// What a command prints: lines for a person, a JSON object for a script.
#[derive(Default)]
struct Out {
    lines: Vec<String>,
    json: Map<String, Value>,
}

impl Out {
    fn line(&mut self, s: impl Into<String>) {
        self.lines.push(s.into());
    }

    fn set(&mut self, k: &str, v: impl Into<Value>) {
        self.json.insert(k.into(), v.into());
    }

    fn print(self, as_json: bool) {
        if as_json {
            println!("{}", Value::Object(self.json));
        } else {
            for l in self.lines {
                println!("{l}");
            }
        }
    }
}

struct Ctx<'a> {
    args: &'a GroupArgs,
    wallet_path: Option<&'a str>,
    wallet: Option<IkeyWallet>,
    http: Http,
}

pub fn run(args: GroupArgs, wallet_path: Option<&str>) -> Result<()> {
    let mut ctx = Ctx {
        args: &args,
        wallet_path,
        wallet: None,
        http: Http::new(),
    };
    let mut out = Out::default();
    let status = ctx.dispatch(&mut out);
    let json = args.json;
    match status {
        Ok(code) => {
            out.print(json);
            if code != 0 {
                std::process::exit(code);
            }
            Ok(())
        }
        Err(e) => {
            if json {
                out.set("error", e.to_string());
                out.print(true);
                std::process::exit(1);
            }
            out.print(false);
            Err(e)
        }
    }
}

fn xid_arg(s: &str) -> Result<[u8; 32]> {
    wire::from_b58_32(s).ok_or_else(|| anyhow!("{s}: not a group XID (base58 of 32 bytes)"))
}

fn b32_arg(s: &str, what: &str) -> Result<[u8; 32]> {
    wire::from_b58_32(s).ok_or_else(|| anyhow!("{s}: not {what} (base58 of 32 bytes)"))
}

fn parse_rule(s: &str) -> Result<Rule> {
    let (k, role) = s
        .split_once('/')
        .ok_or_else(|| anyhow!("{s}: a rule is K/ROLE"))?;
    let k = match k {
        "majority" => Threshold::Majority,
        "all" => Threshold::All,
        n => Threshold::Number(
            n.parse()
                .map_err(|_| anyhow!("{s}: K is a number, majority, or all"))?,
        ),
    };
    Ok(Rule::new(k, role))
}

fn tip_json(seq: u64, entry: &[u8; 32]) -> Value {
    json!({"seq": seq, "entry": wire::b58(entry)})
}

fn verdict_json(v: &Verdict) -> Value {
    match v {
        Verdict::Accept(a) => {
            json!({"verdict": "accept", "seq": a.seq, "entry": wire::b58(&a.entry_hash)})
        }
        Verdict::Pending(p) => json!({"verdict": "pending", "seq": p.seq, "cause": p.cause.name()}),
        Verdict::Conflict(c) => json!({"verdict": "conflict", "seq": c.seq}),
        Verdict::Reject(r) => json!({"verdict": "reject", "seq": r.seq, "reason": r.reason.name()}),
    }
}

fn report_json(r: &Report) -> Value {
    json!({
        "result": r.result.as_str(),
        "exit": r.exit.as_str(),
        "role": r.role,
        "needed": r.needed,
        "can_leave": r.can_leave(),
        "seats": r.seats.iter().map(|s| json!({"xid": wire::b58(&s.xid), "seat": s.seat.as_str(), "word_of": s.word_of})).collect::<Vec<_>>(),
        "contradictions": r.contradictions.iter().map(wire::key_b58).collect::<Vec<_>>(),
    })
}

fn state_lines(out: &mut Out, s: &State) {
    out.line(format!("sequence: {}", s.seq));
    for m in &s.roster {
        out.line(format!(
            "member {} roles {} keys {}",
            wire::b58(&m.xid),
            m.roles.join(","),
            m.keys
                .iter()
                .map(wire::key_b58)
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    for (name, r) in s.policy.rules.iter() {
        out.line(format!("rule {name}: {}", model::rule_text(r)));
    }
    out.line(format!("witness key: {}", wire::key_b58(&s.policy.witness)));
    out.line(match &s.policy.exit {
        Some(k) => format!("exit key: {}", wire::key_b58(k)),
        None => "exit key: none".into(),
    });
    for g in &s.grants {
        out.line(format!("standing grant: {}", wire::b58(g)));
    }
    out.set(
        "state",
        json!({
            "seq": s.seq,
            "roster": s.roster.iter().map(|m| json!({"xid": wire::b58(&m.xid), "roles": m.roles, "keys": m.keys.iter().map(wire::key_b58).collect::<Vec<_>>()})).collect::<Vec<_>>(),
            "rules": s.policy.rules.iter().map(|(n, r)| (n.to_string(), Value::from(model::rule_text(r)))).collect::<Map<_, _>>(),
            "witness": wire::key_b58(&s.policy.witness),
            "exit": s.policy.exit.as_ref().map(wire::key_b58),
            "grants": s.grants.iter().map(|g| wire::b58(g)).collect::<Vec<_>>(),
        }),
    );
}

fn signer_of(id: &BasicIdentity) -> Result<Signer> {
    let seed: [u8; 32] = id
        .ed25519
        .secret
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("the identity's Ed25519 secret is not a 32-byte seed"))?;
    Ok(Signer::from_seed(&seed))
}

impl Ctx<'_> {
    fn wallet(&mut self) -> Result<&IkeyWallet> {
        if self.wallet.is_none() {
            self.wallet = Some(IkeyWallet::load(self.wallet_path)?);
        }
        self.wallet.as_ref().ok_or_else(|| anyhow!("no wallet"))
    }

    fn identity_signer(&mut self, name: &str) -> Result<Signer> {
        let name = name.trim_start_matches('@');
        let w = self.wallet()?;
        let id = w
            .data
            .identities
            .get(name)
            .ok_or_else(|| anyhow!("identity '{name}' not found in the wallet"))?;
        signer_of(id)
    }

    /// A key: `@identity` from the wallet, or base58.
    fn key_arg(&mut self, s: &str) -> Result<Key> {
        if s.starts_with('@') {
            return Ok(self.identity_signer(s)?.key());
        }
        wire::key_from_b58(s)
            .ok_or_else(|| anyhow!("{s}: not a key (base58 of 32 bytes, or @identity)"))
    }

    fn member_arg(&mut self, s: &str) -> Result<Member> {
        let mut parts = s.splitn(3, ':');
        let (Some(x), Some(roles), Some(keys)) = (parts.next(), parts.next(), parts.next()) else {
            bail!("{s}: a member is XID:ROLE[,ROLE]:KEY[,KEY]");
        };
        let xid = b32_arg(x, "a member XID")?;
        let keys = keys
            .split(',')
            .map(|k| self.key_arg(k))
            .collect::<Result<Vec<_>>>()?;
        Ok(model::member(
            xid,
            keys,
            roles.split(',').map(str::to_owned).collect(),
        ))
    }

    fn home(&self) -> Result<Home> {
        match &self.args.home {
            Some(h) => Ok(Home::new(h)),
            None => {
                let wallet = match self.wallet_path {
                    Some(p) => PathBuf::from(p),
                    None => IkeyWallet::default_path()?,
                };
                Ok(Home::new(
                    wallet
                        .parent()
                        .map(|p| p.join("groups"))
                        .unwrap_or_else(|| PathBuf::from("groups")),
                ))
            }
        }
    }

    /// The client for a group: flags win, then the URLs last used.
    fn client(&self, xid: Option<&[u8; 32]>) -> Result<Client<'_>> {
        let home = self.home()?;
        let stored = match xid {
            Some(x) => home.urls(x)?,
            None => Urls::default(),
        };
        let registrar = self.args.registrar.clone().or(stored.registrar);
        let witness = self.args.witness.clone().or(stored.witness);
        for u in registrar.iter().chain(witness.iter()) {
            check_base(u).map_err(|e| anyhow!(e))?;
        }
        if registrar.is_some() && registrar == witness {
            bail!("a registrar and a witness have different base URLs (profile 2.1)");
        }
        Ok(Client {
            home,
            transport: &self.http,
            registrar,
            witness,
            operator: self.args.operator.clone(),
        })
    }

    fn remember(&self, c: &Client<'_>, xid: &[u8; 32]) -> Result<()> {
        let urls = Urls {
            registrar: c.registrar.clone(),
            witness: c.witness.clone(),
        };
        if urls != Urls::default() {
            c.home.put_urls(xid, &urls)?;
        }
        Ok(())
    }

    /// An approval cannot be withdrawn (§8.6): ask before every signature
    /// that leaves this machine.
    fn confirm(&self, out: &mut Out, what: &str) -> Result<()> {
        if self.args.yes {
            return Ok(());
        }
        if !self.args.json && std::io::stdin().is_terminal() {
            std::mem::take(out).print(false);
            let ok = dialoguer::Confirm::new()
                .with_prompt(format!("{what}? A signature cannot be withdrawn"))
                .default(false)
                .interact()?;
            if ok {
                return Ok(());
            }
            bail!("not signed");
        }
        bail!("{what}: refusing to sign without --yes (no terminal to ask on)")
    }

    fn dispatch(&mut self, out: &mut Out) -> Result<i32> {
        match &self.args.command {
            GroupCommand::Found(a) => self.found(a, out).map(|_| 0),
            GroupCommand::Show(a) => self.show(a, out, false),
            GroupCommand::Verify(a) => self.show(a, out, true),
            GroupCommand::Propose(p) => self.propose(p, out).map(|_| 0),
            GroupCommand::Approve(a) => self.approve(a, out).map(|_| 0),
            GroupCommand::Submit { xid, input } => {
                let xid = xid_arg(xid)?;
                let p = read_proposal(input)?;
                let c = self.client(Some(&xid))?;
                let v = c.submit(&xid, &p)?;
                self.remember(&c, &xid)?;
                view_lines(out, &v);
                Ok(0)
            }
            GroupCommand::Settle { xid, entry, input } => self
                .settle(xid, entry.as_deref(), input.as_ref(), out)
                .map(|_| 0),
            GroupCommand::AddKey(a) => self.add_key(a, out).map(|_| 0),
            GroupCommand::Exit(a) => self.exit(a, out).map(|_| 0),
            GroupCommand::Deliver { xid, input } => {
                let xid = xid_arg(xid)?;
                let s = wire::settled_from_bytes(
                    &std::fs::read(input).with_context(|| input.display().to_string())?,
                )?;
                let c = self.client(Some(&xid))?;
                let mut notes = Vec::new();
                c.deliver(&xid, &s, &mut notes)?;
                notes_out(out, &notes);
                Ok(0)
            }
            GroupCommand::Independence(a) => self.independence(a, out).map(|_| 0),
            GroupCommand::Keys(k) => self.keys(k, out).map(|_| 0),
        }
    }

    // -----------------------------------------------------------------------

    fn read(&self, c: &Client<'_>, xid: &[u8; 32], a: &ReadArgs) -> Result<Read> {
        if let Some(t) = &a.trust_tip {
            let (s, e) = t
                .split_once(':')
                .ok_or_else(|| anyhow!("--trust-tip is SEQ:ENTRY"))?;
            c.trust_tip(
                xid,
                s.parse().context("--trust-tip sequence")?,
                b32_arg(e, "an entry hash")?,
            )?;
        }
        let bundle = match &a.bundle {
            Some(p) => Some(std::fs::read(p).with_context(|| p.display().to_string())?),
            None => None,
        };
        Ok(c.read(
            xid,
            &ReadOpts {
                bundle,
                fresh: !a.no_fresh,
                repair: !a.no_repair,
            },
        )?)
    }

    fn current(&self, c: &Client<'_>, xid: &[u8; 32], out: &mut Out) -> Result<Current> {
        let r = c.read(
            xid,
            &ReadOpts {
                bundle: None,
                fresh: true,
                repair: true,
            },
        )?;
        notes_out(out, &r.notes);
        Ok(r.current()?)
    }

    fn show(&mut self, a: &ReadArgs, out: &mut Out, verify_only: bool) -> Result<i32> {
        let xid = xid_arg(&a.xid)?;
        let c = self.client(Some(&xid))?;
        let r = self.read(&c, &xid, a)?;
        self.remember(&c, &xid)?;
        out.set("xid", wire::b58(&xid));
        out.line(format!("group {}", wire::b58(&xid)));
        out.line(format!(
            "verdict: {}",
            flow::verdict_text(&r.outcome.verdict)
        ));
        out.set("verdict", verdict_json(&r.outcome.verdict));
        if let Some(t) = r.outcome.stored.tip {
            out.line(format!(
                "stored tip: {} {}",
                t.seq,
                wire::b58(&t.entry_hash)
            ));
            out.set("stored_tip", tip_json(t.seq, &t.entry_hash));
        }
        if r.tip_refused {
            out.set("tip_refused", true);
        }
        let current = r.outcome.may_proceed(u64::MAX);
        out.line(format!(
            "current head: {}",
            if current { "yes" } else { "no" }
        ));
        out.set("current_head", current);
        notes_out(out, &r.notes);
        let state = match &r.outcome.verdict {
            Verdict::Accept(acc) => Some(acc.state.clone()),
            Verdict::Pending(p) => p.state.clone(),
            Verdict::Conflict(cf) => cf.state.clone(),
            Verdict::Reject(_) => None,
        };
        if !verify_only && let Some(s) = &state {
            state_lines(out, s);
            let mut notes = Vec::new();
            let rep = c.independence(s, !a.no_custody, &mut notes)?;
            notes_out(out, &notes);
            out.line(format!("operator: {}", c.operator_of(s)));
            out.set("operator", c.operator_of(s));
            for l in rep.lines() {
                out.line(l);
            }
            out.set("independence", report_json(&rep));
        }
        Ok(match r.outcome.verdict {
            Verdict::Accept(_) => 0,
            _ if verify_only => 2,
            _ => 0,
        })
    }

    fn found(&mut self, a: &FoundArgs, out: &mut Out) -> Result<()> {
        let (registrar, witness_url, operator, asked) = {
            let c0 = self.client(None)?;
            let asked = match (&a.witness_key, c0.witness()) {
                (Some(_), _) => None,
                (None, Some(w)) => Some(
                    w.service()?
                        .keys
                        .first()
                        .cloned()
                        .ok_or_else(|| anyhow!("the witness names no key"))?,
                ),
                (None, None) => {
                    bail!("give --witness-key, or --witness to ask the witness for its key")
                }
            };
            (
                c0.registrar.clone(),
                c0.witness.clone(),
                c0.operator.clone(),
                asked,
            )
        };
        let witness = match (&a.witness_key, asked) {
            (Some(k), _) => self.key_arg(k)?,
            (None, Some(k)) => k,
            (None, None) => unreachable!(),
        };
        let exit = match &a.exit_key {
            Some(k) => Some(self.key_arg(k)?),
            None => None,
        };
        let rules = Rules {
            roster: parse_rule(&a.roster)?,
            policy: parse_rule(&a.policy)?,
            delegate: a.delegate.as_deref().map(parse_rule).transpose()?,
            revoke: a.revoke.as_deref().map(parse_rule).transpose()?,
        };
        let policy = Policy::v1(rules, witness, exit);
        let roster = a
            .members
            .iter()
            .map(|m| self.member_arg(m))
            .collect::<Result<Vec<_>>>()?;
        let proposer = self.identity_signer(&a.signer)?;
        if !roster.iter().any(|m| m.keys.contains(&proposer.key())) {
            bail!("the proposing identity's key is not on the roster");
        }
        let others = a
            .sign_with
            .iter()
            .map(|n| self.identity_signer(n))
            .collect::<Result<Vec<_>>>()?;
        let c = Client {
            home: self.home()?,
            transport: &self.http,
            registrar,
            witness: witness_url,
            operator,
        };
        let state = model::found_state(&roster, &policy);
        for l in model::changes(
            None,
            &state,
            &model::Body::Found(identikey_group::FoundBody {
                v: 1,
                salt: [0; 16],
                roster: roster.clone(),
                policy: policy.clone(),
                state: [0; 32],
            }),
        ) {
            out.line(l);
        }
        let mut notes = Vec::new();
        let rep = c.independence(&state, true, &mut notes)?;
        notes_out(out, &notes);
        for l in rep.lines() {
            out.line(l);
        }
        out.set("independence", report_json(&rep));
        self.confirm(out, "found this group")?;
        let mut signers: Vec<&Signer> = vec![&proposer];
        signers.extend(others.iter());
        let (xid, p) = flow::found(roster, policy, proposer.public(), &signers);
        out.set("xid", wire::b58(&xid));
        out.line(format!("group {}", wire::b58(&xid)));
        let entry = Entry::decode(&p.op)
            .map_err(|r| anyhow!("not an entry: {}", r.name()))?
            .entry_hash;
        out.set("entry", wire::b58(&entry));
        match flow::check(&xid, None, &p)? {
            Check::Approved(_) if c.witness.is_some() && a.out.is_none() => {
                let mut notes = Vec::new();
                c.settle(&xid, None, &p, &mut notes)?;
                notes_out(out, &notes);
                let r = c.read(
                    &xid,
                    &ReadOpts {
                        bundle: None,
                        fresh: true,
                        repair: false,
                    },
                );
                self.remember(&c, &xid)?;
                match r {
                    Ok(r) => {
                        out.line(format!(
                            "founded: {}",
                            flow::verdict_text(&r.outcome.verdict)
                        ));
                        out.set("verdict", verdict_json(&r.outcome.verdict));
                    }
                    Err(e) => out.line(format!("founded and settled; reading it back: {e}")),
                }
            }
            check => {
                if let Check::Open(r) = check {
                    out.line(format!(
                        "founding proposal is open ({}): every roster key signs it",
                        r.name()
                    ));
                }
                self.place(&c, &xid, &p, a.out.as_ref(), out)?;
            }
        }
        Ok(())
    }

    /// Write a proposal to a file, or submit it.
    fn place(
        &self,
        c: &Client<'_>,
        xid: &[u8; 32],
        p: &Proposal,
        file: Option<&PathBuf>,
        out: &mut Out,
    ) -> Result<Option<ProposalView>> {
        if let Some(f) = file {
            std::fs::write(f, p.to_bytes()).with_context(|| f.display().to_string())?;
            out.line(format!("wrote proposal to {}", f.display()));
            out.set("file", f.display().to_string());
            return Ok(None);
        }
        let v = c.submit(xid, p)?;
        self.remember(c, xid)?;
        view_lines(out, &v);
        Ok(Some(v))
    }

    fn exp(o: &ProposeOpts) -> u64 {
        o.exp
            .unwrap_or_else(|| flow::now() + o.ttl.unwrap_or(DEFAULT_TTL))
    }

    fn propose(&mut self, cmd: &ProposeCommand, out: &mut Out) -> Result<()> {
        let opts = match cmd {
            ProposeCommand::Roster { opts, .. }
            | ProposeCommand::Policy { opts, .. }
            | ProposeCommand::Grant { opts, .. }
            | ProposeCommand::Revoke { opts, .. } => opts,
        };
        let xid = xid_arg(&opts.xid)?;
        let cur = {
            let c = self.client(Some(&xid))?;
            self.current(&c, &xid, out)?
        };
        let change = match cmd {
            ProposeCommand::Roster { set, drop, .. } => Change::Roster {
                set: set
                    .iter()
                    .map(|m| self.member_arg(m))
                    .collect::<Result<_>>()?,
                drop: drop
                    .iter()
                    .map(|d| b32_arg(d, "a member XID"))
                    .collect::<Result<_>>()?,
            },
            ProposeCommand::Policy {
                policy_rule,
                roster_rule,
                delegate_rule,
                no_delegate,
                revoke_rule,
                no_revoke,
                witness_key,
                exit_key,
                no_exit,
                keep,
                void_grants,
                ..
            } => {
                let mut p = cur.state.policy.clone();
                if let Some(r) = policy_rule {
                    p.rules.policy = parse_rule(r)?;
                }
                if let Some(r) = roster_rule {
                    p.rules.roster = parse_rule(r)?;
                }
                if let Some(r) = delegate_rule {
                    p.rules.delegate = Some(parse_rule(r)?);
                }
                if *no_delegate {
                    p.rules.delegate = None;
                }
                if let Some(r) = revoke_rule {
                    p.rules.revoke = Some(parse_rule(r)?);
                }
                if *no_revoke {
                    p.rules.revoke = None;
                }
                if let Some(k) = witness_key {
                    p.witness = self.key_arg(k)?;
                }
                if let Some(k) = exit_key {
                    p.exit = Some(self.key_arg(k)?);
                }
                if *no_exit {
                    p.exit = None;
                }
                let keep = if *void_grants {
                    Vec::new()
                } else if keep.is_empty() {
                    cur.state.grants.clone()
                } else {
                    keep.iter()
                        .map(|g| b32_arg(g, "a grant digest"))
                        .collect::<Result<_>>()?
                };
                Change::Policy { policy: p, keep }
            }
            ProposeCommand::Grant { body, digest, .. }
            | ProposeCommand::Revoke { body, digest, .. } => {
                let g = grant_digest(&xid, body.as_ref(), digest.as_deref())?;
                if matches!(cmd, ProposeCommand::Grant { .. }) {
                    Change::Delegate(g)
                } else {
                    Change::Revoke(g)
                }
            }
        };
        self.propose_change(&xid, &cur, change, opts, &[], out)
            .map(|_| ())
    }

    /// Build, show, confirm, and place a proposal; settle it when it is
    /// already approved.
    fn propose_change(
        &mut self,
        xid: &[u8; 32],
        cur: &Current,
        change: Change,
        opts: &ProposeOpts,
        extra: &[Signer],
        out: &mut Out,
    ) -> Result<Inspected> {
        let mut signers: Vec<Signer> = Vec::new();
        let actor = match (&opts.signer, &opts.actor) {
            (Some(s), _) => {
                let s = self.identity_signer(s)?;
                let a = s.public();
                signers.push(s);
                a
            }
            (None, Some(k)) => {
                if opts.out.is_none() {
                    bail!(
                        "a proposer whose key is not in the wallet has not signed: the registrar refuses it, so write it with --out"
                    );
                }
                *self
                    .key_arg(k)?
                    .ed25519_bytes()
                    .ok_or_else(|| anyhow!("not an Ed25519 key"))?
            }
            (None, None) => bail!("give --as (a wallet identity) or --actor KEY"),
        };
        for n in &opts.sign_with {
            signers.push(self.identity_signer(n)?);
        }
        let refs: Vec<&Signer> = signers.iter().chain(extra.iter()).collect();
        let p = flow::build(xid, cur, &change, Self::exp(opts), actor, &refs);
        let seen = flow::inspect(xid, Some(cur), &p, None)?;
        let c = self.client(Some(xid))?;
        inspected_lines(out, &seen);
        if seen.touches_independence() {
            let mut notes = Vec::new();
            let rep = c.independence(&seen.next, true, &mut notes)?;
            notes_out(out, &notes);
            for l in rep.lines() {
                out.line(l);
            }
            out.set("independence", report_json(&rep));
        }
        self.confirm(out, "propose this entry")?;
        let view = self.place(&c, xid, &p, opts.out.as_ref(), out)?;
        if let Some(v) = view
            && v.status == Status::Approved
            && !opts.no_settle
            && c.witness.is_some()
        {
            settle_out(&c, xid, Some(cur), &v.proposal(), out)?;
        }
        Ok(seen)
    }

    fn proposal_source(
        &self,
        c: &Client<'_>,
        xid: &[u8; 32],
        entry: Option<&str>,
        input: Option<&PathBuf>,
    ) -> Result<(Proposal, Option<[u8; 32]>)> {
        match (entry, input) {
            (Some(e), _) => {
                let e = b32_arg(e, "an entry hash")?;
                let v = c.fetch_proposal(xid, &e)?;
                Ok((v.proposal(), Some(e)))
            }
            (None, Some(f)) => Ok((read_proposal(f)?, None)),
            (None, None) => {
                bail!("give the entry hash of a proposal at the registrar, or --in FILE")
            }
        }
    }

    /// The verified state before a proposal: none for a founding entry.
    fn prior_for(
        &self,
        c: &Client<'_>,
        xid: &[u8; 32],
        p: &Proposal,
        out: &mut Out,
    ) -> Result<Option<Current>> {
        let e = Entry::decode(&p.op).map_err(|r| anyhow!("not an entry: {}", r.name()))?;
        if e.parent.is_none() {
            return Ok(None);
        }
        Ok(Some(self.current(c, xid, out)?))
    }

    fn approve(&mut self, a: &ApproveArgs, out: &mut Out) -> Result<()> {
        let xid = xid_arg(&a.xid)?;
        let signer = self.identity_signer(&a.signer)?;
        let c = self.client(Some(&xid))?;
        let (p, named) = self.proposal_source(&c, &xid, a.entry.as_deref(), a.input.as_ref())?;
        let prior = self.prior_for(&c, &xid, &p, out)?;
        let seen = flow::inspect(&xid, prior.as_ref(), &p, named)?;
        inspected_lines(out, &seen);
        if seen.touches_independence() {
            let mut notes = Vec::new();
            let rep = c.independence(&seen.next, true, &mut notes)?;
            notes_out(out, &notes);
            for l in rep.lines() {
                out.line(l);
            }
            out.set("independence", report_json(&rep));
        }
        self.confirm(out, "approve this entry")?;
        let sig = flow::signature(&seen.entry, &signer);
        match named {
            Some(e) => {
                let v = c.post_signature(&xid, &e, &sig)?;
                self.remember(&c, &xid)?;
                view_lines(out, &v);
                if v.status == Status::Approved && !a.no_settle && c.witness.is_some() {
                    settle_out(&c, &xid, prior.as_ref(), &v.proposal(), out)?;
                }
            }
            None => {
                let merged = flow::merge(&p, sig.sig, sig.key)?;
                let f = a
                    .out
                    .as_ref()
                    .or(a.input.as_ref())
                    .ok_or_else(|| anyhow!("give --out"))?;
                std::fs::write(f, merged.to_bytes()).with_context(|| f.display().to_string())?;
                let status = match flow::check(&xid, prior.as_ref(), &merged)? {
                    Check::Approved(_) => "approved",
                    Check::Open(_) => "open",
                };
                out.line(format!("signed; wrote {} ({status})", f.display()));
                out.set("file", f.display().to_string());
                out.set("status", status);
            }
        }
        Ok(())
    }

    fn settle(
        &mut self,
        xid: &str,
        entry: Option<&str>,
        input: Option<&PathBuf>,
        out: &mut Out,
    ) -> Result<()> {
        let xid = xid_arg(xid)?;
        let c = self.client(Some(&xid))?;
        let (p, named) = self.proposal_source(&c, &xid, entry, input)?;
        let prior = self.prior_for(&c, &xid, &p, out)?;
        flow::inspect(&xid, prior.as_ref(), &p, named)?;
        settle_out(&c, &xid, prior.as_ref(), &p, out)?;
        self.remember(&c, &xid)
    }

    fn add_key(&mut self, a: &AddKeyArgs, out: &mut Out) -> Result<()> {
        let xid = xid_arg(&a.opts.xid)?;
        let seat = b32_arg(&a.member, "a member XID")?;
        let added = self.identity_signer(&a.key)?;
        let cur = {
            let c = self.client(Some(&xid))?;
            self.current(&c, &xid, out)?
        };
        let m = cur
            .state
            .member(&seat)
            .ok_or_else(|| anyhow!("{}: not a member of the group", a.member))?;
        if m.keys.contains(&added.key()) {
            bail!("that key is already on the seat");
        }
        if m.keys.len() >= identikey_group::check::MAX_MEMBER_KEYS {
            bail!(
                "a member lists at most {} keys",
                identikey_group::check::MAX_MEMBER_KEYS
            );
        }
        let mut keys = m.keys.clone();
        keys.push(added.key());
        let member = model::member(seat, keys, m.roles.clone());
        let operator = self.client(Some(&xid))?.operator_of(&cur.state);
        if a.outside {
            // The person's statement about a key in their own wallet (10.4).
            let home = self.home()?;
            let mut sets = home.key_sets(&operator)?;
            sets.own.insert(added.public());
            home.put_key_sets(&operator, &sets)?;
            out.line(format!(
                "recorded key {} as yours and outside operator {operator}",
                wire::key_b58(&added.key())
            ));
        }
        let key_b58 = wire::key_b58(&added.key());
        self.propose_change(
            &xid,
            &cur,
            Change::Roster {
                set: vec![member],
                drop: vec![],
            },
            &a.opts,
            &[added],
            out,
        )?;
        out.set("added_key", key_b58);
        Ok(())
    }

    fn exit(&mut self, a: &ExitArgs, out: &mut Out) -> Result<()> {
        let xid = xid_arg(&a.xid)?;
        let exit_signer = self.identity_signer(&a.exit_identity)?;
        let c = self.client(Some(&xid))?;
        let cur = self.current(&c, &xid, out)?;
        let (p, named) = self.proposal_source(&c, &xid, a.entry.as_deref(), a.input.as_ref())?;
        let seen = flow::inspect(&xid, Some(&cur), &p, named)?;
        inspected_lines(out, &seen);
        let this = seen.entry.entry_hash;
        let others = c.other_approved(&xid, &this)?;
        for o in &others {
            out.line(format!(
                "WARNING: another approved, unsettled entry at this sequence: {}. A dishonest witness can settle it while the exit settles this one; exiting now is a risk to the group (§9.4).",
                wire::b58(&o.entry)
            ));
        }
        out.set(
            "other_approved",
            others
                .iter()
                .map(|o| wire::b58(&o.entry))
                .collect::<Vec<_>>(),
        );
        self.confirm(out, "settle this replacement with the exit key")?;
        let settled = flow::exit_settled(&xid, &cur, &p, &exit_signer, flow::now())?;
        if let Some(f) = &a.out {
            std::fs::write(f, wire::settled_to_bytes(&settled))
                .with_context(|| f.display().to_string())?;
            out.line(format!("wrote the settled entry to {}", f.display()));
            out.set("file", f.display().to_string());
        }
        if c.registrar.is_some() || c.witness.is_some() {
            let mut notes = Vec::new();
            c.deliver(&xid, &settled, &mut notes)?;
            notes_out(out, &notes);
        }
        if c.registrar.is_some() {
            let r = c.read(
                &xid,
                &ReadOpts {
                    bundle: None,
                    fresh: false,
                    repair: false,
                },
            )?;
            out.line(format!(
                "verdict: {}",
                flow::verdict_text(&r.outcome.verdict)
            ));
            out.set("verdict", verdict_json(&r.outcome.verdict));
        }
        out.line(format!(
            "give the incoming witness's operator the log ({}) and the tip: {} {}",
            c.home.bundle_path(&xid).display(),
            cur.seq + 1,
            wire::b58(&this)
        ));
        out.set("tip", tip_json(cur.seq + 1, &this));
        self.remember(&c, &xid)
    }

    fn independence(&mut self, a: &IndependenceArgs, out: &mut Out) -> Result<()> {
        let xid = xid_arg(&a.xid)?;
        let c = self.client(Some(&xid))?;
        let state = if a.entry.is_some() || a.input.is_some() {
            let (p, named) =
                self.proposal_source(&c, &xid, a.entry.as_deref(), a.input.as_ref())?;
            let prior = self.prior_for(&c, &xid, &p, out)?;
            flow::inspect(&xid, prior.as_ref(), &p, named)?.next
        } else {
            self.current(&c, &xid, out)?.state
        };
        let mut notes = Vec::new();
        let rep = c.independence(&state, !a.no_custody, &mut notes)?;
        notes_out(out, &notes);
        out.line(format!("operator: {}", c.operator_of(&state)));
        out.set("operator", c.operator_of(&state));
        for l in rep.lines() {
            out.line(l);
        }
        out.set("independence", report_json(&rep));
        Ok(())
    }

    fn keys(&mut self, k: &KeysCommand, out: &mut Out) -> Result<()> {
        let op =
            self.args.operator.clone().ok_or_else(|| {
                anyhow!("give --operator (ikey group show names a group's operator)")
            })?;
        let home = self.home()?;
        let mut sets = home.key_sets(&op)?;
        let one = |s: &str| {
            wire::from_b58_32(s).ok_or_else(|| anyhow!("{s}: not a key (base58 of 32 bytes)"))
        };
        match k {
            KeysCommand::List => {}
            KeysCommand::Held { keys } => {
                for s in keys {
                    sets.held.insert(one(s)?);
                }
            }
            KeysCommand::Unheld { keys } => {
                for s in keys {
                    sets.held.remove(&one(s)?);
                }
            }
            KeysCommand::Own { identity } => {
                sets.own.insert(self.identity_signer(identity)?.public());
            }
            KeysCommand::Disown { key } => {
                let b = if key.starts_with('@') {
                    self.identity_signer(key)?.public()
                } else {
                    one(key)?
                };
                sets.own.remove(&b);
            }
            KeysCommand::Vouch { key, word_of } => {
                sets.vouched.insert(one(key)?, word_of.clone());
            }
            KeysCommand::Unvouch { key } => {
                sets.vouched.remove(&one(key)?);
            }
        }
        home.put_key_sets(&op, &sets)?;
        out.line(format!("operator {op}"));
        let held: Vec<String> = sets.held.iter().map(|b| wire::b58(b)).collect();
        let own: Vec<String> = sets.own.iter().map(|b| wire::b58(b)).collect();
        for h in &held {
            out.line(format!("held    {h}"));
        }
        for o in &own {
            out.line(format!(
                "own     {o}{}",
                if sets.held.contains(&one(o)?) {
                    "  (also held: one statement is wrong)"
                } else {
                    ""
                }
            ));
        }
        for (v, w) in &sets.vouched {
            out.line(format!("vouched {} on the word of {w}", wire::b58(v)));
        }
        out.set("operator", op);
        out.set("held", held);
        out.set("own", own);
        out.set(
            "vouched",
            sets.vouched
                .iter()
                .map(|(k, w)| (wire::b58(k), Value::from(w.clone())))
                .collect::<Map<_, _>>(),
        );
        Ok(())
    }
}

fn read_proposal(f: &PathBuf) -> Result<Proposal> {
    Ok(Proposal::from_bytes(
        &std::fs::read(f).with_context(|| f.display().to_string())?,
    )?)
}

fn grant_digest(xid: &[u8; 32], body: Option<&PathBuf>, digest: Option<&str>) -> Result<[u8; 32]> {
    match (body, digest) {
        (Some(f), _) => {
            let b = std::fs::read(f).with_context(|| f.display().to_string())?;
            let g = grant::read(&b).map_err(|r| anyhow!("not a grant body: {}", r.name()))?;
            if g.group != *xid {
                bail!("the grant body names another group");
            }
            Ok(grant::digest(&b))
        }
        (None, Some(d)) => b32_arg(d, "a grant digest"),
        (None, None) => bail!("give --body or --digest"),
    }
}

fn notes_out(out: &mut Out, notes: &[String]) {
    for n in notes {
        out.line(format!("note: {n}"));
    }
    if !notes.is_empty() {
        let mut all: Vec<Value> = out
            .json
            .get("notes")
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default();
        all.extend(notes.iter().map(|n| Value::from(n.clone())));
        out.set("notes", all);
    }
}

fn view_lines(out: &mut Out, v: &ProposalView) {
    out.line(format!(
        "proposal {} at {}: {}",
        wire::b58(&v.entry),
        v.seq,
        v.status.as_str()
    ));
    out.set("entry", wire::b58(&v.entry));
    out.set("status", v.status.as_str());
    out.set("seq", v.seq);
}

fn inspected_lines(out: &mut Out, s: &Inspected) {
    out.line(format!("{} at sequence {}", s.kind().as_str(), s.seq()));
    for c in &s.changes {
        out.line(format!("  {c}"));
    }
    if let Some(e) = s.body.exp() {
        out.line(format!("  expires {e} (Unix seconds)"));
    }
    out.line(format!(
        "  signed by {} key(s): {}",
        s.signers().len(),
        s.signers()
            .iter()
            .map(wire::key_b58)
            .collect::<Vec<_>>()
            .join(", ")
    ));
    out.line(match &s.check {
        Check::Approved(_) => "  approved".to_string(),
        Check::Open(r) => format!("  open: {}", r.name()),
    });
    out.set("kind", s.kind().as_str());
    out.set("entry", wire::b58(&s.entry.entry_hash));
    out.set("changes", s.changes.clone());
    out.set("exp", s.body.exp());
    out.set(
        "check",
        match &s.check {
            Check::Approved(_) => "approved".to_string(),
            Check::Open(r) => format!("open:{}", r.name()),
        },
    );
}

fn settle_out(
    c: &Client<'_>,
    xid: &[u8; 32],
    prior: Option<&Current>,
    p: &Proposal,
    out: &mut Out,
) -> Result<()> {
    let mut notes = Vec::new();
    let s = c.settle(xid, prior, p, &mut notes)?;
    notes_out(out, &notes);
    let seq = prior.map_or(0, |c| c.seq + 1);
    out.line(format!("settled at {seq} by the witness, time {}", s.time));
    out.set("settled", json!({"seq": seq, "time": s.time}));
    if c.registrar.is_some() {
        let r = c.read(
            xid,
            &ReadOpts {
                bundle: None,
                fresh: true,
                repair: false,
            },
        )?;
        out.line(format!(
            "verdict: {}",
            flow::verdict_text(&r.outcome.verdict)
        ));
        out.set("verdict", verdict_json(&r.outcome.verdict));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::{CommandFactory as _, Parser};

    #[derive(Parser)]
    struct T {
        #[command(flatten)]
        group: super::GroupArgs,
    }

    #[test]
    fn arguments_are_well_formed() {
        T::command().debug_assert();
    }
}
