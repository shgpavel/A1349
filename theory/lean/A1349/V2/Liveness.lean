module

public import A1349.V2.Budget

/-!
# A1349 v2, layer 3: every queued task runs within a bounded time

The queues as `scx_A1349.bpf.c` runs them.  A queued task sits in a tier DSQ
since its enqueue time `e`, or in STARVED under a key `k` with an insertion
number `q` (the DSQ is ordered by key, equal keys by insertion).

* `scan`, `age_tier_dsqs` at every `ops.dispatch`: if the last scan is at least `Q`
  old, every tier task that has waited more than `CW` moves to STARVED, keyed by
  its enqueue time.
* `dispatch c`, an `ops.dispatch` of CPU `c` that may serve STARVED first: the scan,
  then the first STARVED entry `c` may run is served if it has waited more than `SW`.

Everything else the scheduler does with a queued task is an arbitrary `take`
(auction win, steal, free disposal, direct dispatch, dequeue) or `exile` (tier to
STARVED, keyed by now), at any time and in any number.  So the bound holds for
every auction rule.

Two things are assumed, not proved.  `Fair D c`: CPU `c` has a `dispatch` event at
least once in every `D` ticks.  The code allows one per `AGED_PERIOD_NS` while
`φ > 0` work waits, so `D` is that period plus the longest gap between two
`ops.dispatch` calls.  And a dispatch is atomic: the entry it picks is still queued
when it moves it.  A CPU that loses a race goes on to the next entry for that reason
(`race_first`, `race_next`).
-/

@[expose] public section

namespace A1349.V2.Liveness

open Finset Function

/-- `AGE_SCAN_PERIOD_NS`, `CLUSTER_MAX_WAIT_NS`, `STARVED_MAX_WAIT_NS`. -/
structure Params where
  Q : ℕ
  CW : ℕ
  SW : ℕ

/-- Where a task is queued. `out`: running, sleeping, or in a CPU's local DSQ. -/
inductive Loc
  | out
  | tier (e : ℕ)
  | starved (k q : ℕ)

structure St (τ : Type*) where
  loc : τ → Loc
  lastScan : ℕ

inductive QEv (τ C : Type*)
  | enq (i : τ)
  | enqFloor (i : τ)
  | exile (i : τ)
  | take (i : τ)
  | dispatch (c : C)
  | scan
  | other

/-- STARVED order: by key, equal keys by insertion. -/
def Before (k q k' q' : ℕ) : Prop := k < k' ∨ (k = k' ∧ q ≤ q')

variable {τ C : Type*} [DecidableEq τ]

/-- `demote_expired` on one task. -/
def demote (P : Params) (now n : ℕ) : Loc → Loc
  | .tier e => if e + P.CW < now then .starved e n else .tier e
  | x => x

/-- `age_tier_dsqs`. -/
def aged (P : Params) (now n : ℕ) (s : St τ) : St τ :=
  if s.lastScan + P.Q ≤ now then ⟨fun j => demote P now n (s.loc j), now⟩ else s

/-- `j` is the first STARVED entry CPU `c` may run. -/
def First (allowed : τ → Finset C) (s : St τ) (c : C) (j : τ) (k q : ℕ) : Prop :=
  s.loc j = .starved k q ∧ c ∈ allowed j ∧
    ∀ j' k' q', s.loc j' = .starved k' q' → c ∈ allowed j' → Before k q k' q'

/-- Event number `n`, at time `now`. -/
inductive Step (P : Params) (allowed : τ → Finset C) (now n : ℕ) (s : St τ) :
    QEv τ C → St τ → Prop
  | enq (i : τ) : s.loc i = .out →
      Step P allowed now n s (.enq i) ⟨update s.loc i (.tier now), s.lastScan⟩
  | enqFloor (i : τ) : s.loc i = .out →
      Step P allowed now n s (.enqFloor i) ⟨update s.loc i (.starved now n), s.lastScan⟩
  | exile (i : τ) (e : ℕ) : s.loc i = .tier e →
      Step P allowed now n s (.exile i) ⟨update s.loc i (.starved now n), s.lastScan⟩
  | take (i : τ) :
      Step P allowed now n s (.take i) ⟨update s.loc i .out, s.lastScan⟩
  | serve (c : C) (j : τ) (k q : ℕ) : First allowed (aged P now n s) c j k q → k + P.SW < now →
      Step P allowed now n s (.dispatch c)
        ⟨update (aged P now n s).loc j .out, (aged P now n s).lastScan⟩
  | pass (c : C) : (∀ j k q, (aged P now n s).loc j = .starved k q → c ∈ allowed j →
        ¬ k + P.SW < now) →
      Step P allowed now n s (.dispatch c) (aged P now n s)
  | scan : Step P allowed now n s .scan (aged P now n s)
  | other : Step P allowed now n s .other s

/-- A run of the system: events numbered `0, 1, …` with non-decreasing timestamps. -/
structure Trace (P : Params) (allowed : τ → Finset C) where
  st : ℕ → St τ
  ev : ℕ → QEv τ C
  time : ℕ → ℕ
  mono : Monotone time
  init : st 0 = ⟨fun _ => .out, 0⟩
  step : ∀ n, Step P allowed (time n) n (st n) (ev n) (st (n + 1))

/-- CPU `c` may serve STARVED first at least once in every `D` ticks. -/
def Trace.Fair {P : Params} {allowed : τ → Finset C} (tr : Trace P allowed) (D : ℕ) (c : C) :
    Prop :=
  ∀ t, ∃ n, tr.ev n = .dispatch c ∧ t ≤ tr.time n ∧ tr.time n < t + D

/-! ## What one event can do to one task -/

omit [DecidableEq τ] in
lemma aged_starved {P : Params} {now n : ℕ} {s : St τ} {j : τ} {k q : ℕ}
    (h : s.loc j = .starved k q) : (aged P now n s).loc j = .starved k q := by
  unfold aged; split_ifs <;> simp [demote, h]

omit [DecidableEq τ] in
lemma aged_cases (P : Params) (now n : ℕ) (s : St τ) (j : τ) :
    (aged P now n s).loc j = s.loc j ∨
      ∃ e, s.loc j = .tier e ∧ e + P.CW < now ∧ (aged P now n s).loc j = .starved e n := by
  unfold aged
  split_ifs with h
  · cases hj : s.loc j with
    | out => left; simp [demote, hj]
    | starved k q => left; simp [demote, hj]
    | tier e =>
      by_cases he : e + P.CW < now
      · right; exact ⟨e, rfl, he, by simp [demote, hj, he]⟩
      · left; simp [demote, hj, he]
  · left; rfl

lemma step_cases {P : Params} {allowed : τ → Finset C} {now n : ℕ} {s s' : St τ} {ev : QEv τ C}
    (h : Step P allowed now n s ev s') (j : τ) :
    s'.loc j = s.loc j ∨ s'.loc j = .out ∨
      (s.loc j = .out ∧ ev = .enq j ∧ s'.loc j = .tier now) ∨
      (s.loc j = .out ∧ ev = .enqFloor j ∧ s'.loc j = .starved now n) ∨
      (∃ e, s.loc j = .tier e ∧ ev = .exile j ∧ s'.loc j = .starved now n) ∨
      (∃ e, s.loc j = .tier e ∧ e + P.CW < now ∧ s'.loc j = .starved e n) := by
  cases h with
  | enq i hi =>
    by_cases hj : j = i
    · subst hj; simp [hi]
    · left; simp [update_of_ne hj]
  | enqFloor i hi =>
    by_cases hj : j = i
    · subst hj; simp [hi]
    · left; simp [update_of_ne hj]
  | exile i e hi =>
    by_cases hj : j = i
    · subst hj; simp [hi]
    · left; simp [update_of_ne hj]
  | take i =>
    by_cases hj : j = i
    · subst hj; simp
    · left; simp [update_of_ne hj]
  | serve c i k q _ _ =>
    by_cases hj : j = i
    · subst hj; simp
    · rcases aged_cases P now n s j with h1 | ⟨e, h1, h2, h3⟩
      · left; simpa [update_of_ne hj] using h1
      · right; right; right; right; right
        exact ⟨e, h1, h2, by simpa [update_of_ne hj] using h3⟩
  | pass c _ =>
    rcases aged_cases P now n s j with h1 | ⟨e, h1, h2, h3⟩
    · left; exact h1
    · right; right; right; right; right; exact ⟨e, h1, h2, h3⟩
  | scan =>
    rcases aged_cases P now n s j with h1 | ⟨e, h1, h2, h3⟩
    · left; exact h1
    · right; right; right; right; right; exact ⟨e, h1, h2, h3⟩
  | other => left; rfl

/-- Entries that STARVED can still serve before an entry `(k, q)`. -/
def Ahead (k q : ℕ) : Loc → Prop
  | .out => False
  | .tier e => e < k
  | .starved k' q' => Before k' q' k q

/-- Nobody joins the tasks ahead of `(k, q)` once it is queued: later arrivals and
exiles get a later key, and a demotion only moves a task that was ahead already. -/
lemma ahead_of_step {P : Params} {allowed : τ → Finset C} {now n : ℕ} {s s' : St τ}
    {ev : QEv τ C} (h : Step P allowed now n s ev s') {k q : ℕ} (hq : q < n) (hk : k ≤ now)
    {j : τ} (hj : Ahead k q (s'.loc j)) : Ahead k q (s.loc j) := by
  rcases step_cases h j with h1 | h1 | ⟨h0, _, h1⟩ | ⟨h0, _, h1⟩ | ⟨e, h0, _, h1⟩ | ⟨e, h0, _, h1⟩
  · rwa [h1] at hj
  · rw [h1] at hj; exact hj.elim
  · rw [h1] at hj; simp only [Ahead] at hj; omega
  · rw [h1] at hj; simp only [Ahead, Before] at hj; omega
  · rw [h1] at hj; simp only [Ahead, Before] at hj; omega
  · rw [h1] at hj; rw [h0]; simp only [Ahead, Before] at hj ⊢; omega

/-- While `i` is expired and not served, a dispatch by a CPU that may run `i` serves
some other task that was ahead of `i`. -/
lemma dispatch_serves {P : Params} {allowed : τ → Finset C} {now n : ℕ} {s s' : St τ} {c : C}
    (h : Step P allowed now n s (.dispatch c) s') {i : τ} {k q : ℕ} (hq : q < n)
    (hi : s.loc i = .starved k q) (hi' : s'.loc i ≠ .out) (hc : c ∈ allowed i)
    (hexp : k + P.SW < now) :
    ∃ j, j ≠ i ∧ c ∈ allowed j ∧ Ahead k q (s.loc j) ∧ s'.loc j = .out := by
  have hia := aged_starved (P := P) (now := now) (n := n) hi
  cases h with
  | pass _ hp => exact absurd hexp (hp i k q hia hc)
  | serve _ j kj qj hf _ =>
    obtain ⟨hj, hcj, hmin⟩ := hf
    have hji : j ≠ i := fun e => hi' (by simp [e])
    have hb := hmin i k q hia hc
    refine ⟨j, hji, hcj, ?_, by simp⟩
    rcases aged_cases P now n s j with h1 | ⟨e, h1, _, h3⟩
    · rw [← h1, hj]; exact hb
    · rw [h3] at hj
      injection hj with hk hq'
      subst hk; subst hq'
      rw [h1]; simp only [Ahead, Before] at hb ⊢; omega

/-! ## Invariants along a trace -/

namespace Trace

variable {P : Params} {allowed : τ → Finset C} (tr : Trace P allowed)

/-- A STARVED entry was inserted by an earlier event, under a key no later than it. -/
theorem starved_inv : ∀ (n : ℕ) (j : τ) (k q : ℕ), (tr.st n).loc j = .starved k q →
    q < n ∧ k ≤ tr.time q
  | 0, j, k, q, h => by rw [tr.init] at h; cases h
  | n + 1, j, k, q, h => by
    rcases step_cases (tr.step n) j with h1 | h1 | ⟨_, _, h1⟩ | ⟨_, _, h1⟩ | ⟨e, _, _, h1⟩ |
      ⟨e, _, he, h1⟩
    · obtain ⟨a, b⟩ := starved_inv n j k q (h1 ▸ h)
      exact ⟨by omega, b⟩
    all_goals rw [h1] at h; cases h
    · exact ⟨by omega, le_rfl⟩
    · exact ⟨by omega, le_rfl⟩
    · exact ⟨by omega, by omega⟩

/-- Events that run `age_tier_dsqs`. -/
def Scans (ev : QEv τ C) : Prop := ev = .scan ∨ ∃ c, ev = .dispatch c

/-- Every non-zero `lastScan` is the time of an earlier event that found the scan due. -/
theorem scan_inv : ∀ n : ℕ, (tr.st n).lastScan = 0 ∨
    ∃ m < n, Scans (tr.ev m) ∧ tr.time m = (tr.st n).lastScan ∧
      (tr.st m).lastScan + P.Q ≤ tr.time m
  | 0 => by left; rw [tr.init]
  | n + 1 => by
    have key : (tr.st (n + 1)).lastScan = (tr.st n).lastScan ∨
        Scans (tr.ev n) ∧ tr.time n = (tr.st (n + 1)).lastScan ∧
          (tr.st n).lastScan + P.Q ≤ tr.time n := by
      have hs := tr.step n
      generalize tr.ev n = ev at hs ⊢
      generalize tr.st (n + 1) = s' at hs ⊢
      cases hs with
      | serve c j k q _ _ =>
        unfold aged
        split_ifs with hd
        · exact .inr ⟨.inr ⟨c, rfl⟩, rfl, hd⟩
        · exact .inl rfl
      | pass c _ =>
        unfold aged
        split_ifs with hd
        · exact .inr ⟨.inr ⟨c, rfl⟩, rfl, hd⟩
        · exact .inl rfl
      | scan =>
        unfold aged
        split_ifs with hd
        · exact .inr ⟨.inl rfl, rfl, hd⟩
        · exact .inl rfl
      | _ => exact .inl rfl
    rcases key with h | ⟨h1, h2, h3⟩
    · rw [h]
      rcases scan_inv n with h0 | ⟨m, hm, rest⟩
      · exact .inl h0
      · exact .inr ⟨m, by omega, rest⟩
    · exact .inr ⟨n, by omega, h1, h2, h3⟩

/-- An event that finds the scan due takes every task that waited more than `CW` out
of its tier. -/
theorem scan_demotes {n : ℕ} (hc : Scans (tr.ev n))
    (hd : (tr.st n).lastScan + P.Q ≤ tr.time n) {i : τ} {e : ℕ}
    (hi : (tr.st n).loc i = .tier e) (he : e + P.CW < tr.time n) (e' : ℕ) :
    (tr.st (n + 1)).loc i ≠ .tier e' := by
  have ha : (aged P (tr.time n) n (tr.st n)).loc i = .starved e n := by
    simp [aged, hd, demote, hi, he]
  have hs := tr.step n
  rcases hc with hc | ⟨c, hc⟩
  · rw [hc] at hs
    generalize tr.st (n + 1) = s' at hs ⊢
    cases hs
    rw [ha]; simp
  · rw [hc] at hs
    generalize tr.st (n + 1) = s' at hs ⊢
    cases hs with
    | pass _ _ => rw [ha]; simp
    | serve _ j k q _ _ =>
      by_cases hj : i = j
      · subst hj; simp
      · simp [update_of_ne hj, ha]

/-! ## Bound 1: once in STARVED -/

variable [Fintype τ] [DecidableEq C]

open Classical in
/-- Tasks ahead of `(k, q)` in state `s` that compete with `i` for some CPU. -/
noncomputable def aheadSet (allowed : τ → Finset C) (s : St τ) (i : τ) (k q : ℕ) : Finset τ :=
  univ.filter fun j => j ≠ i ∧ Ahead k q (s.loc j) ∧ (allowed j ∩ allowed i).Nonempty

/-- Task `i` entered STARVED at event `a` under key `k`.  If fewer than `r · m` tasks are
ahead of it, `r` being the number of CPUs it may run on, it leaves the queue within `m`
dispatch periods of the moment it expires.  Nothing is assumed about the auction. -/
theorem starved_bound {i : τ} {a k q D m : ℕ}
    (ha : (tr.st (a + 1)).loc i = .starved k q)
    (hfair : ∀ c ∈ allowed i, tr.Fair D c)
    (hm : (aheadSet allowed (tr.st (a + 1)) i k q).card < (allowed i).card * m) :
    ∃ n, a < n ∧ tr.time n < max (tr.time a + 1) (k + P.SW + 1) + m * D ∧
      (tr.st (n + 1)).loc i = .out := by
  classical
  by_contra hcon
  push Not at hcon
  set T := max (tr.time a + 1) (k + P.SW + 1) with hT
  obtain ⟨hqa, hkq⟩ := tr.starved_inv _ _ _ _ ha
  have hktime : ∀ n, a + 1 ≤ n → k ≤ tr.time n := fun n hn =>
    hkq.trans (tr.mono (by omega))
  -- `i` stays put
  have hstay : ∀ n, a + 1 ≤ n → (∀ n', a < n' → n' < n → tr.time n' < T + m * D) →
      (tr.st n).loc i = .starved k q := by
    intro n hn
    induction n, hn using Nat.le_induction with
    | base => intro _; exact ha
    | succ n hn ih =>
      intro hb
      have h0 := ih (fun n' h1 h2 => hb n' h1 (by omega))
      have hno := hcon n (by omega) (hb n (by omega) (by omega))
      rcases step_cases (tr.step n) i with h1 | h1 | ⟨h2, _, _⟩ | ⟨h2, _, _⟩ | ⟨e, h2, _, _⟩ |
        ⟨e, h2, _, _⟩
      · rw [h1, h0]
      · exact absurd h1 hno
      all_goals rw [h0] at h2; cases h2
  -- nobody joins the tasks ahead
  have hahead : ∀ n n', a + 1 ≤ n → n ≤ n' → ∀ j, Ahead k q ((tr.st n').loc j) →
      Ahead k q ((tr.st n).loc j) := by
    intro n n' hn hnn'
    induction n', hnn' using Nat.le_induction with
    | base => intro j h; exact h
    | succ n' hn' ih =>
      intro j h
      exact ih j (ahead_of_step (tr.step n') (by omega) (hktime n' (by omega)) h)
  -- one served task per CPU of `i` and per period
  have hserve : ∀ p : C × ℕ, p.1 ∈ allowed i ∧ p.2 < m → ∃ n j, a + 1 ≤ n ∧
      tr.ev n = .dispatch p.1 ∧ T + p.2 * D ≤ tr.time n ∧ tr.time n < T + p.2 * D + D ∧
      j ≠ i ∧ p.1 ∈ allowed j ∧ Ahead k q ((tr.st n).loc j) ∧ (tr.st (n + 1)).loc j = .out := by
    rintro ⟨c, w⟩ ⟨hc, hw⟩
    obtain ⟨n, hev, hlo, hhi⟩ := hfair c hc (T + w * D)
    have hTa : tr.time a < T := lt_of_lt_of_le (Nat.lt_succ_self _) (le_max_left _ _)
    have hTk : k + P.SW < T := lt_of_lt_of_le (Nat.lt_succ_self _) (le_max_right _ _)
    have han : a < n := by
      by_contra hle
      have := tr.mono (not_lt.mp hle)
      omega
    have hwD : w * D + D ≤ m * D := by nlinarith
    have hbound : tr.time n < T + m * D := by omega
    have hin := hstay n (by omega) (fun n' _ h2 => lt_of_le_of_lt (tr.mono h2.le) hbound)
    have hst := tr.step n
    rw [hev] at hst
    obtain ⟨j, h1, h2, h3, h4⟩ := dispatch_serves hst (by omega) hin
      (hcon n han hbound) hc (by omega)
    exact ⟨n, j, by omega, hev, hlo, hhi, h1, h2, h3, h4⟩
  have : Nonempty τ := ⟨i⟩
  choose! nn jj hnn using hserve
  have hle : (allowed i ×ˢ range m).card ≤ (aheadSet allowed (tr.st (a + 1)) i k q).card := by
    refine card_le_card_of_injOn jj ?_ ?_
    · intro p hp
      have hp' := mem_product.mp (mem_coe.mp hp)
      obtain ⟨h1, _, _, _, h5, h6, h7, _⟩ := hnn p ⟨hp'.1, mem_range.mp hp'.2⟩
      simp only [aheadSet, coe_filter, mem_univ, true_and, Set.mem_ofPred_eq]
      exact ⟨h5, hahead (a + 1) (nn p) le_rfl h1 _ h7, ⟨p.1, mem_inter.mpr ⟨h6, hp'.1⟩⟩⟩
    · intro p hp p' hp' hjj
      have hq1 := mem_product.mp (mem_coe.mp hp)
      have hq2 := mem_product.mp (mem_coe.mp hp')
      obtain ⟨a1, a2, a3, a4, _, _, a7, a8⟩ := hnn p ⟨hq1.1, mem_range.mp hq1.2⟩
      obtain ⟨b1, b2, b3, b4, _, _, b7, b8⟩ := hnn p' ⟨hq2.1, mem_range.mp hq2.2⟩
      have hn : nn p = nn p' := by
        rcases lt_trichotomy (nn p) (nn p') with h | h | h
        · have := hahead (nn p + 1) (nn p') (by omega) h _ b7
          rw [← hjj, a8] at this; exact this.elim
        · exact h
        · have := hahead (nn p' + 1) (nn p) (by omega) h _ a7
          rw [hjj, b8] at this; exact this.elim
      rw [hn] at a2 a3 a4
      have hc : p.1 = p'.1 := by
        have := a2.symm.trans b2; injection this
      have hw : p.2 = p'.2 := by
        rcases lt_trichotomy p.2 p'.2 with h | h | h
        · have : p.2 * D + D ≤ p'.2 * D := by nlinarith
          omega
        · exact h
        · have : p'.2 * D + D ≤ p.2 * D := by nlinarith
          omega
      exact Prod.ext hc hw
  rw [card_product, card_range] at hle
  omega

/-! ## Bound 2: leaving the tier DSQ -/

omit [Fintype τ] [DecidableEq C] in
/-- A task enqueued to a tier at event `a` leaves it before `CW + Q + D` has passed: it is
taken, or it moves to STARVED under a key between its enqueue time and now. -/
theorem tier_bound {i : τ} {a D : ℕ} {c : C} (hc : tr.Fair D c) (hQ : 0 < P.Q)
    (ha : (tr.st (a + 1)).loc i = .tier (tr.time a)) :
    ∃ n, a < n ∧ tr.time n < tr.time a + P.CW + P.Q + D ∧
      (tr.st n).loc i = .tier (tr.time a) ∧ (tr.st (n + 1)).loc i ≠ .tier (tr.time a) := by
  by_contra hcon
  push Not at hcon
  set B := tr.time a + P.CW + P.Q + D with hB
  have hstay : ∀ n, a + 1 ≤ n → (∀ n', a < n' → n' < n → tr.time n' < B) →
      (tr.st n).loc i = .tier (tr.time a) := by
    intro n hn
    induction n, hn using Nat.le_induction with
    | base => intro _; exact ha
    | succ n hn ih =>
      intro hb
      exact hcon n (by omega) (hb n (by omega) (by omega))
        (ih (fun n' h1 h2 => hb n' h1 (by omega)))
  have hafter : ∀ n, tr.time a < tr.time n → a < n := fun n h => by
    by_contra hle
    have := tr.mono (not_lt.mp hle)
    omega
  -- a scan that is due after `CW` would have moved `i`
  have hscan : ∀ n, Scans (tr.ev n) → tr.time a + P.CW < tr.time n → tr.time n < B →
      (tr.st n).lastScan + P.Q ≤ tr.time n → False := by
    intro n hev hlo hhi hd
    have han := hafter n (by omega)
    have h0 := hstay n (by omega) (fun n' _ h2 => lt_of_le_of_lt (tr.mono h2.le) hhi)
    exact tr.scan_demotes hev hd h0 hlo _ (hcon n han hhi h0)
  obtain ⟨n, hev, hlo, hhi⟩ := hc (tr.time a + P.CW + P.Q)
  by_cases hd : (tr.st n).lastScan + P.Q ≤ tr.time n
  · exact hscan n (.inr ⟨c, hev⟩) (by omega) (by omega) hd
  · rcases tr.scan_inv n with h0 | ⟨m, hmn, hev', htm, hd'⟩
    · omega
    · have := tr.mono hmn.le
      exact hscan m hev' (by omega) (by omega) hd'

/-! ## The end-to-end bound -/

open Classical in
/-- Tasks that share a CPU with `i` (including `i`). -/
noncomputable def rivals (allowed : τ → Finset C) (i : τ) : Finset τ :=
  univ.filter fun j => (allowed j ∩ allowed i).Nonempty

theorem aheadSet_lt_rivals (s : St τ) {i : τ} (hne : (allowed i).Nonempty) (k q : ℕ) :
    (aheadSet allowed s i k q).card < (rivals allowed i).card := by
  classical
  apply card_lt_card
  refine (ssubset_iff_of_subset fun j hj => ?_).mpr ⟨i, ?_, ?_⟩
  · simp only [aheadSet, rivals, mem_filter] at hj ⊢; exact ⟨hj.1, hj.2.2.2⟩
  · simpa [rivals] using hne
  · simp [aheadSet]

/-- **Liveness.**  Whatever the auction does, a task that is enqueued (to a tier, or to
STARVED by the budget floor) leaves the queue before
`CW + Q + D + SW + m · D` has passed, where `m ≥ N_i / r_i`: `r_i` CPUs may run it and
`N_i` tasks share one of them. -/
theorem wait_bound {i : τ} {a D m : ℕ} (hQ : 0 < P.Q) (hne : (allowed i).Nonempty)
    (hfair : ∀ c ∈ allowed i, tr.Fair D c)
    (hm : (rivals allowed i).card ≤ (allowed i).card * m)
    (ha : tr.ev a = .enq i ∨ tr.ev a = .enqFloor i) :
    ∃ n, a < n ∧ tr.time n < tr.time a + P.CW + P.Q + D + P.SW + m * D ∧
      (tr.st (n + 1)).loc i = .out := by
  have hst := tr.step a
  rcases ha with ha | ha
  · -- tier first
    have h1 : (tr.st (a + 1)).loc i = .tier (tr.time a) := by
      rw [ha] at hst
      generalize tr.st (a + 1) = s' at hst ⊢
      cases hst; simp
    obtain ⟨c, hc⟩ := hne
    obtain ⟨n, han, htn, hn, hn'⟩ := tr.tier_bound (hfair c hc) hQ h1
    have key : (tr.st (n + 1)).loc i = .out ∨
        ∃ k q, k ≤ tr.time n ∧ (tr.st (n + 1)).loc i = .starved k q := by
      rcases step_cases (tr.step n) i with h | h | ⟨h, _, _⟩ | ⟨h, _, _⟩ | ⟨e, _, _, h⟩ |
        ⟨e, _, he, h⟩
      · exact absurd (h.trans hn) hn'
      · exact .inl h
      · rw [hn] at h; cases h
      · rw [hn] at h; cases h
      · exact .inr ⟨_, _, le_rfl, h⟩
      · exact .inr ⟨_, _, by omega, h⟩
    rcases key with h | ⟨k, q, hk, h⟩
    · exact ⟨n, han, by omega, h⟩
    · obtain ⟨n', h2, h3, h4⟩ := tr.starved_bound h hfair
        (lt_of_lt_of_le (aheadSet_lt_rivals _ ⟨c, hc⟩ k q) hm)
      refine ⟨n', by omega, lt_of_lt_of_le h3 ?_, h4⟩
      have : max (tr.time n + 1) (k + P.SW + 1) ≤ tr.time a + P.CW + P.Q + D + P.SW :=
        max_le (by omega) (by omega)
      omega
  · -- straight to STARVED
    have h1 : (tr.st (a + 1)).loc i = .starved (tr.time a) a := by
      rw [ha] at hst
      generalize tr.st (a + 1) = s' at hst ⊢
      cases hst; simp
    obtain ⟨n', h2, h3, h4⟩ := tr.starved_bound h1 hfair
      (lt_of_lt_of_le (aheadSet_lt_rivals _ hne _ _) hm)
    refine ⟨n', h2, lt_of_lt_of_le h3 ?_, h4⟩
    have : max (tr.time a + 1) (tr.time a + P.SW + 1) ≤ tr.time a + P.CW + P.Q + D + P.SW :=
      max_le (by omega) (by omega)
    omega

/-- **Liveness, v2.**  A v2 winner can always pay (`v2_budget_feasible`), so there is no
exile and no budget floor, and STARVED holds demoted tasks only.  With `SW ≤ CW` those are
expired when they arrive, and the `SW` term is gone: `STARVED_MAX_WAIT_NS` and
`starve_floor_pct` can go too. -/
theorem v2_wait_bound {i : τ} {a D m : ℕ} (hQ : 0 < P.Q) (hSW : P.SW ≤ P.CW)
    (hno : ∀ n, tr.ev n ≠ .exile i) (hne : (allowed i).Nonempty)
    (hfair : ∀ c ∈ allowed i, tr.Fair D c)
    (hm : (rivals allowed i).card ≤ (allowed i).card * m) (ha : tr.ev a = .enq i) :
    ∃ n, a < n ∧ tr.time n < tr.time a + P.CW + P.Q + D + m * D ∧
      (tr.st (n + 1)).loc i = .out := by
  have hst := tr.step a
  have h1 : (tr.st (a + 1)).loc i = .tier (tr.time a) := by
    rw [ha] at hst
    generalize tr.st (a + 1) = s' at hst ⊢
    cases hst; simp
  obtain ⟨c, hc⟩ := hne
  obtain ⟨n, han, htn, hn, hn'⟩ := tr.tier_bound (hfair c hc) hQ h1
  rcases step_cases (tr.step n) i with h | h | ⟨h, _, _⟩ | ⟨h, _, _⟩ | ⟨e, _, h, _⟩ |
    ⟨e, h0, he, h⟩
  · exact absurd (h.trans hn) hn'
  · exact ⟨n, han, by omega, h⟩
  · rw [hn] at h; cases h
  · rw [hn] at h; cases h
  · exact absurd h (hno n)
  · obtain ⟨n', h2, h3, h4⟩ := tr.starved_bound h hfair
      (lt_of_lt_of_le (aheadSet_lt_rivals _ ⟨c, hc⟩ _ _) hm)
    refine ⟨n', by omega, lt_of_lt_of_le h3 ?_, h4⟩
    have : max (tr.time n + 1) (e + P.SW + 1) ≤ tr.time a + P.CW + P.Q + D :=
      max_le (by omega) (by omega)
    omega

end Trace

/-! ## Atomic dispatch: what a race costs

`scx_bpf_dsq_move` fails when another CPU took the entry since the iterator saw it.
`serve_expired_starved` used to leave its loop then and serve nothing.  Take CPUs that read the
same expired STARVED list `l` before any of them moves an entry (no affinity limits). -/

section Race

variable {α : Type*} [DecidableEq α]

/-- Try the first entry seen; if it is gone, give up. -/
def tryFirst (seen dsq : List α) : List α :=
  match seen with
  | [] => dsq
  | x :: _ => dsq.erase x

/-- The code: if the entry is gone, go on to the next one. -/
def tryNext : List α → List α → List α
  | [], dsq => dsq
  | x :: seen, dsq => if x ∈ dsq then dsq.erase x else tryNext seen dsq

/-- Giving up, however many CPUs race serve one task. -/
theorem race_first (x : α) (xs : List α) (h : (x :: xs).Nodup) (K : ℕ) :
    (tryFirst (x :: xs))^[K + 1] (x :: xs) = xs := by
  induction K with
  | zero => simp [tryFirst]
  | succ K ih =>
    rw [iterate_succ_apply', ih]
    exact List.erase_of_not_mem (List.nodup_cons.mp h).1

lemma tryNext_suffix : ∀ (p r : List α), (p ++ r).Nodup → tryNext (p ++ r) r = r.tail
  | [], [], _ => rfl
  | [], x :: xs, _ => by simp [tryNext]
  | a :: p, r, h => by
    have h' := List.nodup_cons.mp (by simpa using h : (a :: (p ++ r)).Nodup)
    have ha : a ∉ r := fun hr => h'.1 (List.mem_append_right p hr)
    simp only [List.cons_append, tryNext, ha, ite_false]
    exact tryNext_suffix p r h'.2

/-- Going on, `K` racing CPUs serve the `K` oldest tasks. -/
theorem race_next (l : List α) (h : l.Nodup) (K : ℕ) : (tryNext l)^[K] l = l.drop K := by
  induction K with
  | zero => rfl
  | succ K ih =>
    rw [iterate_succ_apply', ih, ← List.tail_drop]
    have := tryNext_suffix (l.take K) (l.drop K) (by rwa [List.take_append_drop])
    rwa [List.take_append_drop] at this

end Race

/-! ## The hypotheses can be met

One CPU, one task, `Q = CW = 1`, `SW = 0`, `D = 2`: enqueued at time 0, passed over at
time 1, demoted and served at time 2. -/

def exP : Params := ⟨1, 1, 0⟩

def exTrace : Trace (τ := Unit) (C := Unit) exP (fun _ => {()}) where
  st n := ⟨fun _ => if n = 1 ∨ n = 2 then .tier 0 else .out, n - 1⟩
  ev n := if n = 0 then .enq () else .dispatch ()
  time n := n
  mono := fun _ _ h => h
  init := by simp
  step n := by
    match n with
    | 0 =>
      have := Step.enq (P := exP) (allowed := fun _ : Unit => ({()} : Finset Unit)) (now := 0)
        (n := 0) (s := ⟨fun _ => .out, 0⟩) () rfl
      convert this using 1 <;> simp [funext_iff]
    | 1 =>
      have := Step.pass (P := exP) (allowed := fun _ : Unit => ({()} : Finset Unit)) (now := 1)
        (n := 1) (s := ⟨fun _ => .tier 0, 0⟩) () (by simp [aged, demote, exP])
      convert this using 1 <;> simp [aged, demote, exP]
    | 2 =>
      have := Step.serve (P := exP) (allowed := fun _ : Unit => ({()} : Finset Unit)) (now := 2)
        (n := 2) (s := ⟨fun _ => .tier 0, 1⟩) () () 0 2
        (by simp [First, aged, demote, exP, Before]) (by simp [exP])
      convert this using 1 <;> simp [aged, demote, exP, funext_iff]
    | n + 3 =>
      have := Step.pass (P := exP) (allowed := fun _ : Unit => ({()} : Finset Unit)) (now := n + 3)
        (n := n + 3) (s := ⟨fun _ => .out, n + 2⟩) () (by simp [aged, demote, exP])
      convert this using 1 <;> simp [aged, demote, exP]

theorem exTrace_fair : exTrace.Fair 2 () := fun t =>
  ⟨t + 1, by simp [exTrace], by simp [exTrace], by simp [exTrace]⟩

/-! ## Why phase 0 cannot be dropped

Prices bound what a task wins per unit of sleep, not how long its rivals wait.  A task
whose sleep earns back each charge can win any number of times in a row; two of them
taking turns keep a lower-ranked task off the core for ever. -/

/-- `n` rounds of: sleep `Δ`, then win a slot for charge `c`. -/
def rounds (Δ c : ℝ) : ℕ → List Ev
  | 0 => []
  | n + 1 => .sleep Δ :: .run c :: rounds Δ c n

theorem sleeper_wins_forever (b : Bucket) {Δ c : ℝ} (hc : 0 ≤ c) (hB : c ≤ b.Bmax)
    (hcr : c ≤ b.credit Δ) : ∀ (n : ℕ) {B : ℝ}, b.Bmax - c ≤ B →
    b.V2Trace c B (rounds Δ c n) ∧ Bucket.runs (rounds Δ c n) = n
  | 0, _, _ => ⟨trivial, rfl⟩
  | n + 1, B, h => by
    have hs : b.step B (.sleep Δ) = b.Bmax := by
      simp only [Bucket.step]; exact min_eq_left (by linarith)
    have hr : b.step b.Bmax (.run c) = b.Bmax - c := by
      simp only [Bucket.step, Bucket.take]; rw [max_eq_left hc, min_eq_left hB]
    obtain ⟨h1, h2⟩ := sleeper_wins_forever b hc hB hcr n (B := b.Bmax - c) le_rfl
    refine ⟨?_, by simp [rounds, Bucket.runs, h2]⟩
    simp only [rounds, Bucket.V2Trace]
    rw [hs, hr]
    exact ⟨⟨le_rfl, hB⟩, h1⟩

end A1349.V2.Liveness

end
