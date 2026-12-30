module

public import A1349.V3.AgedBid

/-!
# A1349 v3: every queued task runs within a bounded time

A CPU that dispatches takes the smallest key among the short tasks it may run, or among the hogs
if there is no such task.  Besides, an overdue hog gets a turn before a waiting short task once per
`P c` (`TURN_PERIOD` in wall time) on each CPU `c`.  All else that happens to a queued task is an
arbitrary `take` (idle CPU, preempting dispatch, dequeue) or `requeue` (renice, affinity change).
Tasks may keep arriving for ever.
-/

@[expose] public section

namespace A1349.V3

open Finset Function

/-- A queue entry: in `LONG_DSQ` or not, `t->key`, CPUs the task may run on. -/
structure Entry (C : Type*) where
  long : Bool
  key : ℕ
  cpus : Finset C

/-- The queued tasks; `none`: running, sleeping or in a local DSQ. -/
abbrev Queue (τ C : Type*) := τ → Option (Entry C)

inductive Ev (τ C : Type*)
  | enq (i : τ)
  | requeue (i : τ)
  | take (i : τ)
  | dispatch (c : C) (turn : Bool)

variable {τ C : Type*} [DecidableEq τ]

/-- `now − turn_at < P c` at event `n`: `c` gave a hog a turn less than `P c` ago. -/
def Recent (P : C → ℕ) (ev : ℕ → Ev τ C) (time : ℕ → ℕ) (n : ℕ) (c : C) : Prop :=
  ∃ n' < n, ev n' = .dispatch c true ∧ time n < time n' + P c

/-- One event at time `now`; the `dispatch` cases are `auction_dispatch`. -/
inductive Step (now : ℕ) (recent : C → Prop) (q : Queue τ C) : Ev τ C → Queue τ C → Prop
  /-- `wake_key` and `requeue_key` never give a key in the past. -/
  | enq (i : τ) (x : Entry C) : q i = none → now ≤ x.key →
      Step now recent q (.enq i) (update q i (some x))
  /-- The key is computed once per wait (`t->queued`). -/
  | requeue (i : τ) (x y : Entry C) : q i = some x → y.key = x.key →
      Step now recent q (.requeue i) (update q i (some y))
  | take (i : τ) : Step now recent q (.take i) (update q i none)
  /-- `c` takes the first short task it may run; no hog it may run is overdue, unless `recent`. -/
  | short (c : C) (j : τ) (x : Entry C) : q j = some x → c ∈ x.cpus → x.long = false →
      (∀ i y, q i = some y → c ∈ y.cpus →
        if y.long then now ≤ y.key ∨ recent c else x.key ≤ y.key) →
      Step now recent q (.dispatch c false) (update q j none)
  /-- `c` takes the first hog it may run.  A short task it may run waits only if this is a turn,
  which needs an overdue hog and `¬ recent`. -/
  | hog (c : C) (b : Bool) (j : τ) (x : Entry C) : q j = some x → c ∈ x.cpus → x.long = true →
      (∀ i y, q i = some y → c ∈ y.cpus → if y.long then x.key ≤ y.key else b) →
      (b → x.key < now ∧ ¬ recent c) → Step now recent q (.dispatch c b) (update q j none)
  /-- `c` keeps its previous task, whose new key (`≥ now`) is smaller, or finds no task. -/
  | keep (c : C) : (∀ i y, q i = some y → c ∈ y.cpus → now ≤ y.key ∨ y.long ∧ recent c) →
      Step now recent q (.dispatch c false) q

namespace Step

variable {now : ℕ} {recent : C → Prop} {q q' : Queue τ C} {e : Ev τ C}

/-- A queued task has the key it had before the event, or it came now. -/
lemma key (h : Step now recent q e q') {j : τ} {y : Entry C} (hy : q' j = some y) :
    (∃ x, q j = some x ∧ x.key = y.key) ∨ (q j = none ∧ now ≤ y.key) := by
  cases h <;> (try simp only [update_apply] at hy) <;> (try split_ifs at hy) <;> simp_all

lemma not_recent {c : C} (h : Step now recent q (.dispatch c true) q') : ¬ recent c := by
  cases h with | hog _ _ _ _ _ _ _ _ hb => exact (hb rfl).2

/-- **Overtaking bound.**  A dispatch by a CPU that may run the overdue task `i` serves `i` or one of
its class with no larger key, unless it is a turn and `i` short, or `recent` and `i` a hog. -/
theorem overtake {c : C} {b : Bool} {i : τ} {y : Entry C}
    (h : Step now recent q (.dispatch c b) q') (hi : q i = some y) (hc : c ∈ y.cpus)
    (hi' : q' i ≠ none) (hy : y.key < now) (hb : b → y.long) (hr : y.long → recent c → b) :
    ∃ j x, j ≠ i ∧ q j = some x ∧ c ∈ x.cpus ∧ x.key ≤ y.key ∧ x.long = y.long ∧ q' j = none := by
  cases h with
  | short _ j x hj hcx hl hmin =>
    have h := hmin i y hi hc
    cases hL : y.long <;> simp [hL] at h hr
    · exact ⟨j, x, fun e => hi' (by simp [e]), hj, hcx, h, hl, by simp⟩
    · exact absurd h (by simp [hr, hy])
  | hog _ _ j x hj hcx hl hmin _ =>
    have h := hmin i y hi hc
    cases hL : y.long <;> simp [hL] at h hb
    · simp [h] at hb
    · exact ⟨j, x, fun e => hi' (by simp [e]), hj, hcx, h, hl, by simp⟩
  | keep _ hmin =>
    rcases hmin i y hi hc with h | ⟨h1, h2⟩
    · omega
    · exact absurd (hr h1 h2) (by simp)

end Step

/-- A run of the system: events `0, 1, …` with non-decreasing times, from any starting queue. -/
structure Trace (τ : Type*) [DecidableEq τ] (P : C → ℕ) where
  q : ℕ → Queue τ C
  ev : ℕ → Ev τ C
  time : ℕ → ℕ
  mono : Monotone time
  step : ∀ n, Step (time n) (Recent P ev time n) (q n) (ev n) (q (n + 1))

namespace Trace

variable {P : C → ℕ} (tr : Trace τ P)

/-- A task that is out of the queue after event `n` comes back with a key that is not before. -/
lemma fresh {n n' : ℕ} (hn : n < n') {j : τ} (h0 : tr.q (n + 1) j = none) :
    ∀ {x}, tr.q n' j = some x → tr.time n ≤ x.key := by
  induction n', hn using Nat.le_induction with
  | base => intro x hx; simp [h0] at hx
  | succ n' hn ih =>
    intro x hx
    rcases (tr.step n').key hx with ⟨y, hy, he⟩ | ⟨_, he⟩
    exacts [he ▸ ih hy, (tr.mono (by omega)).trans he]

/-- The wait of `i` that starts at event `a` with key `k`; `L`: `i` is a hog. -/
structure Wait (L : Bool) (i : τ) (a k D m : ℕ) (A : Finset C) (R : Finset τ) : Prop where
  starts : tr.q a i = none ∧ ∃ x, tr.q (a + 1) i = some x ∧ x.key = k
  /-- While it waits, `i` stays in its class and may run on all of `A`. -/
  own : ∀ n x, tr.q n i = some x → x.key = k → x.long = L ∧ A ⊆ x.cpus
  /-- `D`: each of these CPUs dispatches in every window of this length.  (An idle CPU with
  nothing to run may be given `keep` events, which change nothing.) -/
  fair : ∀ c ∈ A, ∀ t, ∃ n b, tr.ev n = .dispatch c b ∧ t ≤ tr.time n ∧ tr.time n < t + D
  /-- `R` has every rival of the same class with a key up to `k` that is queued after `k`. -/
  rivals : ∀ n j x, k < tr.time n → j ≠ i → tr.q n j = some x → x.key ≤ k → x.long = L →
    (∃ c ∈ A, c ∈ x.cpus) → j ∈ R
  /-- `m > N / r` for `N` rivals and `r` CPUs. -/
  few : R.card < A.card * m

variable {tr} {L : Bool} {i : τ} {a k D m : ℕ} {A : Finset C} {R : Finset τ}

/-- Counting: if in every window of length `W` after `k` each CPU of `i` has a dispatch that
is a turn only if `i` is a hog and that may not skip `i`, then `i` leaves within `m` windows. -/
lemma Wait.leaves (w : tr.Wait L i a k D m A R) {W : ℕ}
    (h : ∀ c ∈ A, ∀ s, ∃ n b, tr.ev n = .dispatch c b ∧ s ≤ tr.time n ∧ tr.time n < s + W ∧
      (b → L) ∧ (L → Recent P tr.ev tr.time n c → b)) :
    ∃ n, a < n ∧ tr.time n ≤ k + m * W ∧ tr.q (n + 1) i = none := by
  by_contra hcon
  push Not at hcon
  have hak : tr.time a ≤ k := by
    obtain ⟨h0, x, hx, rfl⟩ := w.starts
    simpa [h0] using (tr.step a).key hx
  have hstay : ∀ n, a < n → tr.time n ≤ k + m * W → ∃ x, tr.q n i = some x ∧ x.key = k := by
    intro n hn
    induction n, hn using Nat.le_induction with
    | base => exact fun _ => w.starts.2
    | succ n hn ih =>
      intro hb
      have hb' := (tr.mono n.le_succ).trans hb
      obtain ⟨x, hx, hxk⟩ := ih hb'
      obtain ⟨y, hy⟩ := Option.ne_none_iff_exists'.mp (hcon n hn hb')
      rcases (tr.step n).key hy with ⟨z, hz, he⟩ | ⟨hz, _⟩ <;> rw [hx] at hz <;> cases hz
      exact ⟨y, hy, he ▸ hxk⟩
  have hserve : ∀ p : C × ℕ, p ∈ A ×ˢ range m → ∃ n j, (∃ b, tr.ev n = .dispatch p.1 b) ∧
      k + 1 + p.2 * W ≤ tr.time n ∧ tr.time n < k + 1 + p.2 * W + W ∧ j ∈ R ∧
      (∃ x, tr.q n j = some x ∧ x.key ≤ k) ∧ tr.q (n + 1) j = none := by
    rintro ⟨c, u⟩ hp
    obtain ⟨hc, hu⟩ := mem_product.mp hp
    obtain ⟨n, b, hev, hlo, hhi, hbL, hrec⟩ := h c hc (k + 1 + u * W)
    have huW : u * W + W ≤ m * W := by
      rw [← Nat.succ_mul]; exact Nat.mul_le_mul_right W (mem_range.mp hu)
    have han : a < n := lt_of_not_ge fun h => by have := tr.mono h; omega
    obtain ⟨y, hy, rfl⟩ := hstay n han (by omega)
    obtain ⟨rfl, hA⟩ := w.own n y hy rfl
    obtain ⟨j, x, hj, hx, hcx, hk, hl, hout⟩ :=
      (hev ▸ tr.step n).overtake hy (hA hc) (hcon n han (by omega)) (by omega) hbL hrec
    exact ⟨n, j, ⟨b, hev⟩, hlo, hhi, w.rivals n j x (by omega) hj hx hk hl ⟨c, hc, hcx⟩,
      ⟨x, hx, hk⟩, hout⟩
  have : Nonempty τ := ⟨i⟩
  choose! nn jj hby hlo hhi hR hin hout using hserve
  have hlt : ∀ p ∈ A ×ˢ range m, ∀ p' ∈ A ×ˢ range m, jj p = jj p' → ¬ nn p < nn p' := by
    intro p hp p' hp' hjj hn
    obtain ⟨x, hx, hxk⟩ := hin p' hp'
    have := tr.fresh hn (hout p hp) (hjj ▸ hx)
    have := hlo p hp
    omega
  refine absurd w.few (not_lt.mpr ?_)
  rw [← card_range m, ← card_product]
  refine card_le_card_of_injOn jj (fun p hp => hR p hp) fun p hp p' hp' hjj => ?_
  have hn : nn p = nn p' :=
    le_antisymm (not_lt.mp (hlt p' hp' p hp hjj.symm)) (not_lt.mp (hlt p hp p' hp' hjj))
  obtain ⟨b, hc⟩ := hby p hp
  obtain ⟨b', hc'⟩ := hby p' hp'
  have hl := hlo p hp
  have hu := hhi p hp
  rw [hn] at hc hl hu
  refine Prod.ext (Ev.dispatch.inj (hc.symm.trans hc')).1 (by_contra fun hne => ?_)
  rcases Nat.lt_or_gt_of_ne hne with h | h <;> nlinarith [hlo p' hp', hhi p' hp']

/-- **Liveness, short tasks.**  If the next dispatch after a hog's turn comes within `E < P`, a
short task leaves the queue within `m·(D + E)` of its key. -/
theorem short_bound (w : tr.Wait false i a k D m A R) {E : ℕ} (hE : ∀ c ∈ A, E < P c)
    (hrev : ∀ c ∈ A, ∀ n, tr.ev n = .dispatch c true →
      ∃ n' > n, ∃ b, tr.ev n' = .dispatch c b ∧ tr.time n' ≤ tr.time n + E) :
    ∃ n, a < n ∧ tr.time n ≤ k + m * (D + E) ∧ tr.q (n + 1) i = none := by
  refine w.leaves fun c hc s => ?_
  obtain ⟨n, _ | _, hn, h1, h2⟩ := w.fair c hc s
  · exact ⟨n, false, hn, h1, by omega, by simp, by simp⟩
  · obtain ⟨n', hlt, _ | _, hn', h3⟩ := hrev c hc n hn
    · exact ⟨n', false, hn', h1.trans (tr.mono hlt.le), by omega, by simp, by simp⟩
    · exact absurd ⟨n, hlt, hn, by have := hE c hc; omega⟩ (hn' ▸ tr.step n').not_recent

/-- **Liveness, hogs.**  A hog leaves the queue within `m·(P + D)` of its key. -/
theorem long_bound (w : tr.Wait true i a k D m A R) {Pm : ℕ} (hP : ∀ c ∈ A, P c ≤ Pm) :
    ∃ n, a < n ∧ tr.time n ≤ k + m * (Pm + D) ∧ tr.q (n + 1) i = none := by
  refine w.leaves fun c hc s => ?_
  have := hP c hc
  obtain ⟨n, b, hn, h1, h2⟩ := w.fair c hc (s + Pm)
  by_cases hr : Recent P tr.ev tr.time n c
  · obtain ⟨n', hlt, hn', h3⟩ := hr
    have := tr.mono hlt.le
    exact ⟨n', true, hn', by omega, by omega, by simp, by simp⟩
  · exact ⟨n, b, hn, by omega, by omega, by simp, fun _ h => absurd h hr⟩

/-- **Service floor.**  `i` always wants to run: its `j`-th wait starts at event `a j` with key
`k j`, it leaves the queue within `B` of that key, runs for `s j ≥ σ` and is back with a key that
follows `requeue` for a cost of at most `c·s`, `c = max (κ·w₀/w) 1`.  Then its share of one CPU
from `k 0` on is at least `σ / (c·σ + B)`. -/
theorem service_floor {a k s : ℕ → ℕ} {B : ℕ} {c σ : ℝ} (hc : 0 < c) (hσ : 0 < σ)
    (hleave : ∀ j, ∃ n, a j < n ∧ tr.time n ≤ k j + B ∧ tr.q (n + 1) i = none)
    (hkey : ∀ j n, a j < n → tr.q (n + 1) i = none →
      (k (j + 1) : ℝ) ≤ max (k j : ℝ) (tr.time n) + c * s j)
    (hle : ∀ j, tr.time (a j) ≤ k j) (hs : ∀ j, σ ≤ s j) (n : ℕ) (hn : k 0 < tr.time (a n)) :
    σ / (c * σ + B) ≤ (∑ j ∈ range n, (s j : ℝ)) / ((tr.time (a n) : ℝ) - k 0) := by
  have key : σ * ((k n : ℝ) - k 0) ≤ (∑ j ∈ range n, (s j : ℝ)) * (c * σ + B) := by
    clear hn
    induction n with
    | zero => simp
    | succ n ih =>
      obtain ⟨e, h1, h2, h3⟩ := hleave n
      have h4 : max (k n : ℝ) (tr.time e) ≤ k n + B :=
        max_le (by linarith [B.cast_nonneg (α := ℝ)]) (by exact_mod_cast h2)
      have h5 : σ * k (n + 1) ≤ σ * (k n + B + c * s n) :=
        mul_le_mul_of_nonneg_left (by linarith [hkey n e h1 h3]) hσ.le
      have h6 := mul_le_mul_of_nonneg_right (hs n) (B.cast_nonneg (α := ℝ))
      rw [sum_range_succ]
      linarith
  have h1 : (tr.time (a n) : ℝ) ≤ k n := by exact_mod_cast hle n
  have h2 : (0 : ℝ) < tr.time (a n) - k 0 := sub_pos.mpr (by exact_mod_cast hn)
  exact (div_le_div_iff₀ (by positivity) h2).mpr
    ((mul_le_mul_of_nonneg_left (by linarith) hσ.le).trans key)

/-! ## The hypotheses can be met

One task on one CPU, a hog if `L`; `P = 2`.  It is served at every even event, by a turn if it is a
hog, and queued again one tick later. -/

def exTrace (L : Bool) : Trace Unit (fun _ : Unit => 2) where
  q e _ := if e % 2 = 1 then none else some ⟨L, e, {()}⟩
  ev e := if e % 2 = 1 then .enq () else .dispatch () L
  time e := e + 1
  mono := fun _ _ h => Nat.succ_le_succ h
  step e := by
    rcases Nat.mod_two_eq_zero_or_one e with h | h
    · simp only [h, show (e + 1) % 2 = 1 by omega, zero_ne_one, ite_true, ite_false]
      rw [show (fun _ : Unit => none) = update (fun _ => some ⟨L, e, {()}⟩) () none by
        funext u; simp]
      cases L
      · exact .short () () _ rfl (by simp) rfl fun _ _ hy _ => by cases hy; simp
      · refine .hog () true () _ rfl (by simp) rfl (fun _ _ hy _ => by cases hy; simp)
          fun _ => ⟨Nat.lt_succ_self e, fun ⟨n', hlt, he, ht⟩ => ?_⟩
        by_cases h1 : n' % 2 = 1
        · simp [h1] at he
        · dsimp only at ht; omega
    · simp only [h, show (e + 1) % 2 = 0 by omega, zero_ne_one, ite_true, ite_false]
      convert Step.enq (q := fun _ => none) () ⟨L, e + 1, {()}⟩ rfl le_rfl using 1
      funext u; simp

theorem exTrace_wait (L : Bool) (j : ℕ) :
    (exTrace L).Wait L () (2 * j + 1) (2 * j + 2) 2 1 {()} ∅ where
  starts := ⟨by simp [exTrace], ⟨L, 2 * j + 2, {()}⟩, by simp [exTrace]; omega, rfl⟩
  own n x hx _ := by simp only [exTrace] at hx; split_ifs at hx; cases hx; simp
  fair _ _ t := ⟨2 * (t / 2), L, by simp [exTrace], by constructor <;> dsimp [exTrace] <;> omega⟩
  rivals _ _ _ _ h := absurd rfl h
  few := by simp

example (j : ℕ) := short_bound (exTrace_wait false j) (E := 0) (by simp)
  (by intro _ _ n h; simp only [exTrace] at h; split_ifs at h; cases h)

example (n : ℕ) (hn : 0 < n) :=
  service_floor (tr := exTrace true) (a := fun j => 2 * j + 1) (k := fun j => 2 * j + 2)
    (s := fun _ => 1) (c := 1) (σ := 1) one_pos one_pos
    (fun j => long_bound (exTrace_wait true j) (Pm := 2) (by simp))
    (fun j e hj he => by simp only [exTrace] at he ⊢; split_ifs at he; norm_cast; omega)
    (fun _ => le_rfl) (by simp) n (by simp only [exTrace]; omega)

end Trace

end A1349.V3

end
