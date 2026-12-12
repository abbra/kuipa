//! The VOLE-in-the-head proof (`DESIGN.md` §2): a non-interactive
//! zero-knowledge proof of knowledge of a circuit input whose public
//! outputs are the given bits, at a security level λ ([`Level`]) the
//! system crypto policy picks.
//!
//! 1. **VOLE.** For each of `λ/8` trees the prover expands a GGM tree of
//!    `LEAVES` leaves and each leaf to `L` pseudorandom bits.  Tree `i`
//!    gives `uᵢ = ⊕ rₓ` and the columns `⊕_{x: bitᵦ(x)} rₓ`; the
//!    corrections `cᵢ = u₀ ⊕ uᵢ` make one `u` for all, and the λ columns
//!    make each row `vⱼ ∈ GF(2^λ)`.  Once the verifier knows `Δ` and
//!    every leaf but leaf `Δᵢ` of each tree, it computes `qⱼ = vⱼ + uⱼ·Δ`.
//! 2. **VOLE check.** Before `Δ`, the prover sends a GF(2)-linear
//!    universal hash of `u` and a digest of the hashes of the columns;
//!    the verifier checks each column's hash against `Δ`'s bit.  Wrong
//!    corrections pass only by guessing a whole tree's share of `Δ`.
//! 3. **Witness.** `d = w ⊕ u` commits the witness (inputs and AND
//!    outputs); `Kⱼ = qⱼ + dⱼΔ = vⱼ + wⱼΔ` is the verifier's MAC.
//! 4. **QuickSilver.** XOR and NOT act on MACs locally.  Each AND, and
//!    each public output, is a constraint; their random combination
//!    under `η`, masked by λ spare VOLE bits, is `A₀ + A₁Δ` exactly when
//!    every constraint holds.
//! 5. **Opening.** `Δ` is drawn after everything; the prover opens all
//!    leaves but leaf `Δᵢ` of each tree (its co-path, and the hidden
//!    leaf's commitment, so the verifier checks the commitment digest).
//!
//! Challenges come from a SHA-512 transcript over the level, the
//! circuit, the public outputs and every prover message.  The length
//! layout is `L = ℓ + 2λ`: `ℓ` witness bits, λ QuickSilver mask bits, λ
//! VOLE check mask bits.

use native_ossl::rand::Rand;

use crate::circuit::{Circuit, Gate};
use crate::field::{Field, Level};
use crate::gf128::Gf;
use crate::gf256::Gf256;
use crate::primitives::{Hash, Prg, Seed, Transcript, hash};
use crate::{Error, Result};

/// Tree depth: 8 bits of `Δ` per tree, so `λ/8` trees.
pub(crate) const DEPTH: usize = 8;
/// Leaves per tree.
pub(crate) const LEAVES: usize = 1 << DEPTH;
const DOMAIN: &str = "ml-dsa-zk/v1 proof";
const MAGIC: &[u8; 5] = b"IPZK\x01";

fn bit(bytes: &[u8], j: usize) -> bool {
    (bytes[j / 8] >> (j % 8)) & 1 == 1
}

fn xor_into(acc: &mut [u8], r: &[u8]) {
    for (a, b) in acc.iter_mut().zip(r) {
        *a ^= b;
    }
}

/// One tree's opening: the co-path to the hidden leaf, leaf level
/// first, and the hidden leaf's commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Opening {
    copath: [Seed; DEPTH],
    hidden: Hash,
}

/// Typed proof fields parameterized by the level's field `F`, so `u_hash`,
/// `a0`, and `a1` are guaranteed to have the exact field-element width.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TypedProof<F: Field> {
    salt: [u8; 32],
    h_com: Hash,
    corrections: Vec<Vec<u8>>,
    u_hash: F,
    h_v: Hash,
    d: Vec<u8>,
    a0: F,
    a1: F,
    openings: Vec<Opening>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ProofData {
    L128(TypedProof<Gf>),
    L256(TypedProof<Gf256>),
}

/// A proof, at the level it was made at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    data: ProofData,
}

/// Sizes that follow from the circuit and the level.
struct Layout {
    lambda: usize,
    tau: usize,
    ell: usize,
    l: usize,
    lbytes: usize,
    dbytes: usize,
}

impl Layout {
    fn of(level: Level, circuit: &Circuit) -> Self {
        let lambda = level.lambda();
        let ell = circuit.witness_bits();
        let l = ell + 2 * lambda;
        Self {
            lambda,
            tau: lambda / DEPTH,
            ell,
            l,
            lbytes: l.div_ceil(8),
            dbytes: ell.div_ceil(8),
        }
    }
}

fn node_seed(master: &Seed, tree: usize) -> Result<Seed> {
    let h = hash(
        "ml-dsa-zk/v1 tree root",
        &[master, &(tree as u64).to_le_bytes()],
    )?;
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    Ok(out)
}

fn commit(salt: &[u8; 32], tree: usize, leaf: usize, seed: &Seed) -> Result<Hash> {
    hash(
        "ml-dsa-zk/v1 leaf",
        &[
            salt,
            &(tree as u64).to_le_bytes(),
            &(leaf as u64).to_le_bytes(),
            seed,
        ],
    )
}

/// The universal hash of the VOLE check: `Σ_{j<ℓ+λ} bitⱼ·χʲ⁺¹ +
/// Σ_t bit_{ℓ+λ+t}·xᵗ`, GF(2)-linear in the bits; the last λ bits mask
/// it.
fn vole_hash<F: Field>(bits: &[u8], powers: &[F], layout: &Layout) -> F {
    let mut h = F::ZERO;
    for (j, p) in powers.iter().enumerate() {
        h += p.times_bit(bit(bits, j));
    }
    let base = layout.ell + layout.lambda;
    for t in 0..layout.lambda {
        h += F::x_pow(t).times_bit(bit(bits, base + t));
    }
    h
}

fn powers<F: Field>(chi: F, n: usize) -> Vec<F> {
    let mut out = Vec::with_capacity(n);
    let mut p = chi;
    for _ in 0..n {
        out.push(p);
        p = p * chi;
    }
    out
}

fn column_digest<F: Field>(hashes: &[F]) -> Result<Hash> {
    let bytes: Vec<u8> = hashes.iter().flat_map(|h| h.to_vec()).collect();
    hash("ml-dsa-zk/v1 columns", &[&bytes])
}

/// The rows `Σ_c bitⱼ(column c)·xᶜ`.
fn rows<F: Field>(columns: &[Vec<u8>], l: usize) -> Vec<F> {
    let mut out = vec![F::ZERO; l];
    for (c, col) in columns.iter().enumerate() {
        for (j, row) in out.iter_mut().enumerate() {
            *row += F::x_pow(c).times_bit(bit(col, j));
        }
    }
    out
}

fn gf_challenge<F: Field>(t: &mut Transcript, label: &str) -> Result<F> {
    let mut b = vec![0u8; F::BITS / 8];
    t.challenge(label, &mut b)?;
    Ok(F::from_slice(&b))
}

/// Typestate markers for the 5-round Fiat–Shamir schedule shared by prover
/// and verifier.
struct Committed;
struct VoleChecked;
struct Quicksilver;

struct VoleTranscript<S> {
    inner: Transcript,
    _state: std::marker::PhantomData<S>,
}

impl VoleTranscript<Committed> {
    fn start(
        level: Level,
        circuit: &Circuit,
        outputs: &[bool],
        salt: &[u8; 32],
        h_com: &Hash,
        corrections: &[Vec<u8>],
    ) -> Result<Self> {
        let mut t = Transcript::new(DOMAIN)?;
        t.absorb("level", &[level.id()])?;
        t.absorb("circuit", &circuit.digest()?)?;
        let out: Vec<u8> = outputs.iter().map(|b| u8::from(*b)).collect();
        t.absorb("outputs", &out)?;
        t.absorb("salt", salt)?;
        t.absorb("commitments", h_com)?;
        for c in corrections {
            t.absorb("correction", c)?;
        }
        Ok(Self {
            inner: t,
            _state: std::marker::PhantomData,
        })
    }

    fn challenge_chi<F: Field>(mut self) -> Result<(F, VoleTranscript<VoleChecked>)> {
        let chi = gf_challenge(&mut self.inner, "chi")?;
        Ok((
            chi,
            VoleTranscript {
                inner: self.inner,
                _state: std::marker::PhantomData,
            },
        ))
    }
}

impl VoleTranscript<VoleChecked> {
    fn absorb_vole_and_witness<F: Field>(
        mut self,
        u_hash: F,
        h_v: &Hash,
        masked: &[u8],
    ) -> Result<(F, VoleTranscript<Quicksilver>)> {
        self.inner.absorb("u hash", &u_hash.to_vec())?;
        self.inner.absorb("column hashes", h_v)?;
        self.inner.absorb("witness", masked)?;
        let eta = gf_challenge(&mut self.inner, "eta")?;
        Ok((
            eta,
            VoleTranscript {
                inner: self.inner,
                _state: std::marker::PhantomData,
            },
        ))
    }
}

impl VoleTranscript<Quicksilver> {
    fn finish_delta<F: Field>(mut self, a0: F, a1: F, tau: usize) -> Result<Vec<u8>> {
        self.inner.absorb("a0", &a0.to_vec())?;
        self.inner.absorb("a1", &a1.to_vec())?;
        let mut delta = vec![0u8; tau];
        self.inner.challenge("delta", &mut delta)?;
        Ok(delta)
    }
}

/// Prove that `input` makes `circuit`'s outputs what they are, at the
/// level the system crypto policy calls for ([`Level::from_system`]);
/// returns the proof and the outputs it states.
///
/// # Errors
///
/// [`Error::Malformed`] for a malformed input, or an
/// OpenSSL error, also for a policy that cannot be read.
pub fn prove(circuit: &Circuit, input: &[bool]) -> Result<(Proof, Vec<bool>)> {
    prove_at(Level::from_system()?, circuit, input)
}

/// [`prove`] at `level`.
///
/// # Errors
///
/// As [`prove`].
pub fn prove_at(level: Level, circuit: &Circuit, input: &[bool]) -> Result<(Proof, Vec<bool>)> {
    match level {
        Level::L128 => {
            let (typed, outputs) = prove_in::<Gf>(level, circuit, input)?;
            Ok((
                Proof {
                    data: ProofData::L128(typed),
                },
                outputs,
            ))
        }
        Level::L256 => {
            let (typed, outputs) = prove_in::<Gf256>(level, circuit, input)?;
            Ok((
                Proof {
                    data: ProofData::L256(typed),
                },
                outputs,
            ))
        }
    }
}

fn prove_in<F: Field>(
    level: Level,
    circuit: &Circuit,
    input: &[bool],
) -> Result<(TypedProof<F>, Vec<bool>)> {
    let (wires, outputs) = circuit.evaluate(input)?;
    let layout = Layout::of(level, circuit);
    let tau = layout.tau;
    let mut witness: Vec<bool> = input.to_vec();
    for (index, gate) in circuit.gates().iter().enumerate() {
        if matches!(gate, Gate::And(..)) {
            witness.push(wires[circuit.inputs() as usize + index]);
        }
    }
    let prg = Prg::new()?;
    let mut salt = [0u8; 32];
    Rand::fill(&mut salt)?;
    let mut master = [0u8; 32];
    Rand::fill_private(&mut master)?;

    // 1. The trees, their leaves' commitments, u and the columns.
    let Commitments {
        trees,
        coms,
        us,
        columns,
    } = commit_trees(&prg, &master, &salt, &layout)?;
    let h_com = hash("ml-dsa-zk/v1 commitments", &[&salt, &coms])?;
    // The bits past L are never read; zero them, for one encoding.
    let tail = if layout.l.is_multiple_of(8) {
        0xff
    } else {
        (1u8 << (layout.l % 8)) - 1
    };
    let corrections: Vec<Vec<u8>> = us[1..]
        .iter()
        .map(|ui| {
            let mut c: Vec<u8> = us[0].iter().zip(ui).map(|(a, b)| a ^ b).collect();
            if let Some(last) = c.last_mut() {
                *last &= tail;
            }
            c
        })
        .collect();
    let vole_u = &us[0];

    // 2. The VOLE check's hashes.
    let transcript = VoleTranscript::start(level, circuit, &outputs, &salt, &h_com, &corrections)?;
    let (chi, transcript) = transcript.challenge_chi::<F>()?;
    let pw = powers(chi, layout.ell + layout.lambda);
    let u_hash = vole_hash(vole_u, &pw, &layout);
    let col_hashes: Vec<F> = columns.iter().map(|c| vole_hash(c, &pw, &layout)).collect();
    let h_v = column_digest(&col_hashes)?;

    // 3. The witness, masked.
    let mut masked = vec![0u8; layout.dbytes];
    for (j, wj) in witness.iter().enumerate() {
        if *wj ^ bit(vole_u, j) {
            masked[j / 8] |= 1 << (j % 8);
        }
    }
    let (eta, transcript) = transcript.absorb_vole_and_witness(u_hash, &h_v, &masked)?;

    // 4. QuickSilver over the MACs vⱼ.
    let vole_v: Vec<F> = rows(&columns, layout.l);
    let (a0, a1) = quicksilver_sums(circuit, &witness, &vole_v, vole_u, &layout, eta);

    // 5. Δ, and the openings.
    let delta = transcript.finish_delta(a0, a1, tau)?;
    let openings = openings(&trees, &salt, &delta)?;
    Ok((
        TypedProof {
            salt,
            h_com,
            corrections,
            u_hash,
            h_v,
            d: masked,
            a0,
            a1,
            openings,
        },
        outputs,
    ))
}

/// The seed trees, the leaf commitments, the per-tree `u` vectors and the
/// columns of the VOLE correlation, as [`prove_in`] needs them.
struct Commitments {
    trees: Vec<Vec<Seed>>,
    coms: Vec<u8>,
    us: Vec<Vec<u8>>,
    columns: Vec<Vec<u8>>,
}

fn commit_trees(prg: &Prg, master: &Seed, salt: &[u8; 32], layout: &Layout) -> Result<Commitments> {
    let tau = layout.tau;
    let mut trees: Vec<Vec<Seed>> = Vec::with_capacity(tau);
    let mut coms = Vec::with_capacity(tau * LEAVES * 64);
    let mut us: Vec<Vec<u8>> = Vec::with_capacity(tau);
    let mut columns = vec![vec![0u8; layout.lbytes]; tau * DEPTH];
    let mut r = vec![0u8; layout.lbytes];
    for i in 0..tau {
        let mut nodes = vec![[0u8; 32]; 2 * LEAVES];
        nodes[1] = node_seed(master, i)?;
        for node in 1..LEAVES {
            let (left, right) = prg.children(&nodes[node])?;
            nodes[2 * node] = left;
            nodes[2 * node + 1] = right;
        }
        let mut u = vec![0u8; layout.lbytes];
        for leaf in 0..LEAVES {
            let seed = nodes[LEAVES + leaf];
            coms.extend_from_slice(&commit(salt, i, leaf, &seed)?);
            prg.expand(&seed, &mut r)?;
            xor_into(&mut u, &r);
            for depth in 0..DEPTH {
                if (leaf >> depth) & 1 == 1 {
                    xor_into(&mut columns[DEPTH * i + depth], &r);
                }
            }
        }
        us.push(u);
        trees.push(nodes);
    }
    Ok(Commitments {
        trees,
        coms,
        us,
        columns,
    })
}

/// QuickSilver's two sums, `a0` and `a1`, over the gates and the outputs,
/// with the mask's `λ` terms added in.
fn quicksilver_sums<F: Field>(
    circuit: &Circuit,
    witness: &[bool],
    vole_v: &[F],
    vole_u: &[u8],
    layout: &Layout,
    eta: F,
) -> (F, F) {
    let mut macs: Vec<(bool, F)> = (0..circuit.inputs() as usize)
        .map(|col| (witness[col], vole_v[col]))
        .collect();
    let mut next = circuit.inputs() as usize;
    let (mut a0, mut a1) = (F::ZERO, F::ZERO);
    let mut weight = eta;
    for gate in circuit.gates() {
        let mac = match *gate {
            Gate::Xor(lhs, rhs) => {
                let (x, y) = (macs[lhs.index()], macs[rhs.index()]);
                (x.0 ^ y.0, x.1 + y.1)
            }
            Gate::Not(src) => {
                let x = macs[src.index()];
                (!x.0, x.1)
            }
            Gate::And(lhs, rhs) => {
                let (x, y) = (macs[lhs.index()], macs[rhs.index()]);
                let fresh = (witness[next], vole_v[next]);
                next += 1;
                a0 += weight * (x.1 * y.1);
                a1 += weight * (x.1.times_bit(y.0) + y.1.times_bit(x.0) + fresh.1);
                weight = weight * eta;
                fresh
            }
        };
        macs.push(mac);
    }
    for out in circuit.outputs() {
        a1 += weight * macs[out.index()].1;
        weight = weight * eta;
    }
    let (mut mask_value, mut mask_mac) = (F::ZERO, F::ZERO);
    for power in 0..layout.lambda {
        let col = layout.ell + power;
        mask_value += F::x_pow(power).times_bit(bit(vole_u, col));
        mask_mac += F::x_pow(power) * vole_v[col];
    }
    a0 += mask_mac;
    a1 += mask_value;
    (a0, a1)
}

/// The openings: each tree's co-path to its hidden leaf, and that leaf's
/// commitment.
fn openings(trees: &[Vec<Seed>], salt: &[u8; 32], delta: &[u8]) -> Result<Vec<Opening>> {
    trees
        .iter()
        .enumerate()
        .map(|(i, nodes)| {
            let hidden = usize::from(delta[i]);
            let mut copath = [[0u8; 32]; DEPTH];
            let mut node = LEAVES + hidden;
            for slot in &mut copath {
                *slot = nodes[node ^ 1];
                node >>= 1;
            }
            Ok(Opening {
                copath,
                hidden: commit(salt, i, hidden, &nodes[LEAVES + hidden])?,
            })
        })
        .collect()
}

/// Verify `proof` that some input makes `circuit`'s outputs `outputs`,
/// refusing a proof weaker than the system crypto policy calls for
/// ([`Level::from_system`]).
///
/// # Errors
///
/// [`Error::Invalid`] for a proof that does not verify, [`Error::Weak`]
/// for one below the policy's level, [`Error::Malformed`] for one of the
/// wrong shape, or an OpenSSL error, also for a policy that cannot be
/// read.
pub fn verify(circuit: &Circuit, outputs: &[bool], proof: &Proof) -> Result<()> {
    verify_at(Level::from_system()?, circuit, outputs, proof)
}

/// [`verify`], requiring a proof of at least `minimum`.
///
/// # Errors
///
/// As [`verify`].
pub fn verify_at(minimum: Level, circuit: &Circuit, outputs: &[bool], proof: &Proof) -> Result<()> {
    let level = proof.level();
    if level < minimum {
        return Err(Error::Weak(level));
    }
    match &proof.data {
        ProofData::L128(typed) => verify_in::<Gf>(Level::L128, circuit, outputs, typed),
        ProofData::L256(typed) => verify_in::<Gf256>(Level::L256, circuit, outputs, typed),
    }
}

fn verify_in<F: Field>(
    level: Level,
    circuit: &Circuit,
    outputs: &[bool],
    proof: &TypedProof<F>,
) -> Result<()> {
    let layout = Layout::of(level, circuit);
    let tau = layout.tau;
    if outputs.len() != circuit.outputs().len()
        || proof.corrections.len() != tau - 1
        || proof.corrections.iter().any(|c| c.len() != layout.lbytes)
        || proof.d.len() != layout.dbytes
        || proof.openings.len() != tau
    {
        return Err(Error::Malformed("proof shape"));
    }
    let transcript = VoleTranscript::start(
        level,
        circuit,
        outputs,
        &proof.salt,
        &proof.h_com,
        &proof.corrections,
    )?;
    let (chi, transcript) = transcript.challenge_chi::<F>()?;
    let (eta, transcript) =
        transcript.absorb_vole_and_witness(proof.u_hash, &proof.h_v, &proof.d)?;
    let delta_bytes = transcript.finish_delta(proof.a0, proof.a1, tau)?;
    let delta = F::from_slice(&delta_bytes);

    let (coms, columns) = opened_columns(proof, &layout, &delta_bytes)?;
    let h_com = hash("ml-dsa-zk/v1 commitments", &[&proof.salt, &coms])?;
    if h_com != proof.h_com {
        return Err(Error::Invalid);
    }

    // The VOLE check: every column's hash is the prover's, shifted by
    // ũ where Δ's bit is set.
    let pw = powers(chi, layout.ell + layout.lambda);
    let expected: Vec<F> = columns
        .iter()
        .enumerate()
        .map(|(c, col)| vole_hash(col, &pw, &layout) + proof.u_hash.times_bit(delta.bit(c)))
        .collect();
    if column_digest(&expected)? != proof.h_v {
        return Err(Error::Invalid);
    }

    if !quicksilver_holds(circuit, outputs, proof, &layout, &columns, eta, delta) {
        return Err(Error::Invalid);
    }
    Ok(())
}

/// The commitments of the opened leaves, and the columns of Q they fill
/// in: every leaf but the hidden one, and the hidden leaf's share from the
/// correction.
fn opened_columns<F: Field>(
    proof: &TypedProof<F>,
    layout: &Layout,
    delta_bytes: &[u8],
) -> Result<(Vec<u8>, Vec<Vec<u8>>)> {
    let prg = Prg::new()?;
    let tau = layout.tau;
    let mut coms = Vec::with_capacity(tau * LEAVES * 64);
    let mut columns = vec![vec![0u8; layout.lbytes]; tau * DEPTH];
    let mut r = vec![0u8; layout.lbytes];
    for (i, opening) in proof.openings.iter().enumerate() {
        let hidden = usize::from(delta_bytes[i]);
        let mut known: Vec<Option<Seed>> = vec![None; 2 * LEAVES];
        let mut node = LEAVES + hidden;
        for seed in &opening.copath {
            known[node ^ 1] = Some(*seed);
            node >>= 1;
        }
        for node in 1..LEAVES {
            if let Some(seed) = known[node] {
                let (left, right) = prg.children(&seed)?;
                known[2 * node] = Some(left);
                known[2 * node + 1] = Some(right);
            }
        }
        for leaf in 0..LEAVES {
            if leaf == hidden {
                coms.extend_from_slice(&opening.hidden);
                continue;
            }
            let seed = known[LEAVES + leaf].ok_or(Error::Invalid)?;
            coms.extend_from_slice(&commit(&proof.salt, i, leaf, &seed)?);
            prg.expand(&seed, &mut r)?;
            let shifted = leaf ^ hidden;
            for depth in 0..DEPTH {
                if (shifted >> depth) & 1 == 1 {
                    xor_into(&mut columns[DEPTH * i + depth], &r);
                }
            }
        }
        if i > 0 {
            for depth in 0..DEPTH {
                if (hidden >> depth) & 1 == 1 {
                    xor_into(&mut columns[DEPTH * i + depth], &proof.corrections[i - 1]);
                }
            }
        }
    }
    Ok((coms, columns))
}

/// Whether the QuickSilver sum `a0 + a1·Δ` equals the MACs' sum the
/// verifier computes from the columns of Q.
fn quicksilver_holds<F: Field>(
    circuit: &Circuit,
    outputs: &[bool],
    proof: &TypedProof<F>,
    layout: &Layout,
    columns: &[Vec<u8>],
    eta: F,
    delta: F,
) -> bool {
    let (a0, a1) = (proof.a0, proof.a1);
    let q_rows: Vec<F> = rows(columns, layout.l);
    let mac_key = |col: usize| q_rows[col] + delta.times_bit(bit(&proof.d, col));
    let mut macs: Vec<F> = (0..circuit.inputs() as usize).map(mac_key).collect();
    let mut next = circuit.inputs() as usize;
    let mut lhs = F::ZERO;
    let mut weight = eta;
    for gate in circuit.gates() {
        let mac = match *gate {
            Gate::Xor(a, b) => macs[a.index()] + macs[b.index()],
            Gate::Not(src) => macs[src.index()] + delta,
            Gate::And(a, b) => {
                let fresh = mac_key(next);
                next += 1;
                lhs += weight * (macs[a.index()] * macs[b.index()] + fresh * delta);
                weight = weight * eta;
                fresh
            }
        };
        macs.push(mac);
    }
    for (out, value) in circuit.outputs().iter().zip(outputs) {
        lhs += weight * ((macs[out.index()] + delta.times_bit(*value)) * delta);
        weight = weight * eta;
    }
    for power in 0..layout.lambda {
        lhs += F::x_pow(power) * q_rows[layout.ell + power];
    }
    lhs == a0 + a1 * delta
}

impl<F: Field> TypedProof<F> {
    fn to_bytes(&self, level: Level) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(level.id());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.h_com);
        for c in &self.corrections {
            out.extend_from_slice(c);
        }
        out.extend_from_slice(&self.u_hash.to_vec());
        out.extend_from_slice(&self.h_v);
        out.extend_from_slice(&self.d);
        out.extend_from_slice(&self.a0.to_vec());
        out.extend_from_slice(&self.a1.to_vec());
        for o in &self.openings {
            for s in &o.copath {
                out.extend_from_slice(s);
            }
            out.extend_from_slice(&o.hidden);
        }
        out
    }

    fn from_payload(layout: &Layout, bytes: &[u8]) -> Result<Self> {
        let fbytes = F::BITS / 8;
        let mut at = MAGIC.len() + 1;
        let mut take = |n: usize| {
            let s = &bytes[at..at + n];
            at += n;
            s
        };
        let arr32 = |s: &[u8]| -> [u8; 32] { s.try_into().expect("32 bytes") };
        let arr64 = |s: &[u8]| -> Hash { s.try_into().expect("64 bytes") };
        let salt = arr32(take(32));
        let h_com = arr64(take(64));
        let corrections: Vec<Vec<u8>> = (0..layout.tau - 1)
            .map(|_| take(layout.lbytes).to_vec())
            .collect();
        let u_hash = F::from_slice(take(fbytes));
        let h_v = arr64(take(64));
        let d = take(layout.dbytes).to_vec();
        let a0 = F::from_slice(take(fbytes));
        let a1 = F::from_slice(take(fbytes));
        let openings = (0..layout.tau)
            .map(|_| {
                let mut copath = [[0u8; 32]; DEPTH];
                for s in &mut copath {
                    *s = arr32(take(32));
                }
                Opening {
                    copath,
                    hidden: arr64(take(64)),
                }
            })
            .collect();
        let padded = |v: &[u8], bits: usize| {
            !bits.is_multiple_of(8) && v.last().is_some_and(|b| b >> (bits % 8) != 0)
        };
        if corrections.iter().any(|c| padded(c, layout.l)) || padded(&d, layout.ell) {
            return Err(Error::Malformed("proof padding"));
        }
        Ok(Self {
            salt,
            h_com,
            corrections,
            u_hash,
            h_v,
            d,
            a0,
            a1,
            openings,
        })
    }
}

impl Proof {
    /// The level it was made at.
    #[must_use]
    pub fn level(&self) -> Level {
        match &self.data {
            ProofData::L128(_) => Level::L128,
            ProofData::L256(_) => Level::L256,
        }
    }

    /// The encoding: `IPZK ‖ 1 ‖ level(1)`, then every field in order, at
    /// the sizes the circuit and the level fix.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.data {
            ProofData::L128(p) => p.to_bytes(Level::L128),
            ProofData::L256(p) => p.to_bytes(Level::L256),
        }
    }

    /// The encoded size of a proof for `circuit` at `level`.
    #[must_use]
    pub fn size(level: Level, circuit: &Circuit) -> usize {
        let layout = Layout::of(level, circuit);
        let fbytes = layout.lambda / 8;
        // magic and level, salt, h_com, corrections, ũ, h_V, d, A₀ and
        // A₁, openings
        6 + 32
            + 64
            + (layout.tau - 1) * layout.lbytes
            + fbytes
            + 64
            + layout.dbytes
            + 2 * fbytes
            + layout.tau * (DEPTH * 32 + 64)
    }

    /// Parse a proof for `circuit`, at the level it names.  Unused bits
    /// past the vectors' lengths must be zero, so a proof has one
    /// encoding.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`].
    ///
    /// # Panics
    ///
    /// Never: the length is checked before any field is read.
    pub fn from_bytes(circuit: &Circuit, bytes: &[u8]) -> Result<Self> {
        if bytes.len() < MAGIC.len() + 1 || !bytes.starts_with(MAGIC) {
            return Err(Error::Malformed("proof"));
        }
        let level = Level::from_id(bytes[MAGIC.len()])?;
        let layout = Layout::of(level, circuit);
        if bytes.len() != Self::size(level, circuit) {
            return Err(Error::Malformed("proof"));
        }
        let data = match level {
            Level::L128 => ProofData::L128(TypedProof::from_payload(&layout, bytes)?),
            Level::L256 => ProofData::L256(TypedProof::from_payload(&layout, bytes)?),
        };
        Ok(Self { data })
    }
}
