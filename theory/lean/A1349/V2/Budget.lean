module

public import A1349.V2.Mechanism

/-!
# A1349 v2, layer 2: budget dynamics over traces

One task's token bucket as the code runs it (`budget_replenish`, `budget_charge`):
a sleep of `Δ` ns credits `ρ · min(Δ, T)` capped at `B^max`
(`ρ = w / REPLENISH_DIV`, `T = REPLENISH_IDLE_CAP`); a run asks for a charge `c`
and takes `min(max(c, 0), B)`.

Results: the bucket stays in `[0, B^max]`; what a task pays over any trace is at
most its starting budget plus what its sleep earned; so if every win costs at
least `π > 0`, a task that never sleeps wins at most `B₀/π` times.  With `π = 0`
it wins forever, and a price floor proportional to `W̄` is no floor: under a
hog-only load `W̄` decays to `0`.  The v2 charge `p + c_κ m` has the floor `c_κ m`.
-/

@[expose] public section

namespace A1349.V2

/-- Token bucket parameters. -/
structure Bucket where
  Bmax : ℝ
  ρ : ℝ
  T : ℝ
  Bmax_nonneg : 0 ≤ Bmax
  ρ_nonneg : 0 ≤ ρ
  T_nonneg : 0 ≤ T

/-- A trace event: a sleep of `Δ` ns, or a run that asks for a charge `c`. -/
inductive Ev
  | sleep (Δ : ℝ)
  | run (c : ℝ)

namespace Bucket

variable (k : Bucket)

/-- `ρ · min(Δ, T)`. -/
noncomputable def credit (Δ : ℝ) : ℝ := k.ρ * min (max Δ 0) k.T

lemma credit_nonneg (Δ : ℝ) : 0 ≤ k.credit Δ :=
  mul_nonneg k.ρ_nonneg (le_min (le_max_right _ _) k.T_nonneg)

/-- What a run takes from budget `B`: `min(max(c, 0), B)`. -/
noncomputable def take (B c : ℝ) : ℝ := min (max c 0) B

noncomputable def step (B : ℝ) : Ev → ℝ
  | .sleep Δ => min k.Bmax (B + k.credit Δ)
  | .run c => B - take B c

noncomputable def charged (B : ℝ) : Ev → ℝ
  | .sleep _ => 0
  | .run c => take B c

/-- Budget after a trace. -/
noncomputable def final : ℝ → List Ev → ℝ
  | B, [] => B
  | B, e :: es => final (k.step B e) es

/-- Total taken over a trace. -/
noncomputable def paid : ℝ → List Ev → ℝ
  | _, [] => 0
  | B, e :: es => charged B e + paid (k.step B e) es

/-- Total sleep credit a trace can earn, before the cap. -/
noncomputable def earned : List Ev → ℝ
  | [] => 0
  | .sleep Δ :: es => k.credit Δ + earned es
  | .run _ :: es => earned es

/-- Number of runs that take at least `π`. -/
noncomputable def nPaid (π : ℝ) : ℝ → List Ev → ℕ
  | _, [] => 0
  | B, .sleep Δ :: es => nPaid π (k.step B (.sleep Δ)) es
  | B, .run c :: es => (if π ≤ take B c then 1 else 0) + nPaid π (k.step B (.run c)) es

lemma take_nonneg {B : ℝ} (hB : 0 ≤ B) (c : ℝ) : 0 ≤ take B c :=
  le_min (le_max_right _ _) hB

lemma take_le (B c : ℝ) : take B c ≤ B := min_le_right _ _

/-- The bucket stays in `[0, B^max]`. -/
theorem step_mem {B : ℝ} (h0 : 0 ≤ B) (h1 : B ≤ k.Bmax) (e : Ev) :
    0 ≤ k.step B e ∧ k.step B e ≤ k.Bmax := by
  cases e with
  | sleep Δ =>
    exact ⟨le_min k.Bmax_nonneg (add_nonneg h0 (k.credit_nonneg Δ)), min_le_left _ _⟩
  | run c =>
    have := take_le B c
    have := take_nonneg h0 c
    exact ⟨by simp only [step]; linarith, by simp only [step]; linarith⟩

theorem final_mem : ∀ {B : ℝ} (es : List Ev), 0 ≤ B → B ≤ k.Bmax →
    0 ≤ k.final B es ∧ k.final B es ≤ k.Bmax
  | _, [], h0, h1 => ⟨h0, h1⟩
  | _, e :: es, h0, h1 => by
    obtain ⟨a, b⟩ := k.step_mem h0 h1 e
    exact final_mem es a b

/-- Conservation: what is taken plus what is left never exceeds what was there plus
what sleep earned. -/
theorem paid_add_final_le : ∀ {B : ℝ} (es : List Ev), 0 ≤ B →
    k.paid B es + k.final B es ≤ B + k.earned es
  | _, [], _ => by simp [paid, final, earned]
  | B, .sleep Δ :: es, h0 => by
    have hs : 0 ≤ k.step B (.sleep Δ) := le_min k.Bmax_nonneg (add_nonneg h0 (k.credit_nonneg Δ))
    have ih := paid_add_final_le es hs
    have hle : k.step B (.sleep Δ) ≤ B + k.credit Δ := min_le_right _ _
    simp only [paid, final, earned, charged]
    linarith
  | B, .run c :: es, h0 => by
    have ht := take_le B c
    have hs : 0 ≤ k.step B (.run c) := by simp only [step]; linarith
    have ih := paid_add_final_le es hs
    simp only [paid, final, earned, charged, step] at ih ⊢
    linarith

theorem paid_le {B : ℝ} (es : List Ev) (h0 : 0 ≤ B) (h1 : B ≤ k.Bmax) :
    k.paid B es ≤ B + k.earned es := by
  have := k.paid_add_final_le es h0
  have := (k.final_mem es h0 h1).1
  linarith

theorem nPaid_mul_le {π : ℝ} (hπ : 0 ≤ π) : ∀ {B : ℝ} (es : List Ev), 0 ≤ B →
    (k.nPaid π B es : ℝ) * π ≤ k.paid B es
  | _, [], _ => by simp [nPaid, paid]
  | B, .sleep Δ :: es, h0 => by
    have hs : 0 ≤ k.step B (.sleep Δ) := le_min k.Bmax_nonneg (add_nonneg h0 (k.credit_nonneg Δ))
    have ih := nPaid_mul_le hπ es hs
    simpa [nPaid, paid, charged] using ih
  | B, .run c :: es, h0 => by
    have ht := take_le B c
    have hs : 0 ≤ k.step B (.run c) := by simp only [step]; linarith
    have ih := nPaid_mul_le hπ es hs
    have htn := take_nonneg h0 c
    simp only [nPaid, paid, charged]
    push_cast
    split_ifs with h
    · nlinarith
    · nlinarith

/-- Wins that cost at least `π > 0` are bounded by the starting budget plus sleep credit. -/
theorem nPaid_le {π : ℝ} (hπ : 0 < π) {B : ℝ} (es : List Ev) (h0 : 0 ≤ B) (h1 : B ≤ k.Bmax) :
    (k.nPaid π B es : ℝ) ≤ (B + k.earned es) / π := by
  rw [le_div_iff₀ hπ]
  exact (k.nPaid_mul_le hπ.le es h0).trans (k.paid_le es h0 h1)

/-- A task that never sleeps: at most `B₀/π` wins that cost `≥ π`. -/
theorem nPaid_le_of_no_sleep {π : ℝ} (hπ : 0 < π) {B : ℝ} (cs : List ℝ) (h0 : 0 ≤ B)
    (h1 : B ≤ k.Bmax) : (k.nPaid π B (cs.map Ev.run) : ℝ) ≤ B / π := by
  have he : k.earned (cs.map Ev.run) = 0 := by
    induction cs with
    | nil => rfl
    | cons c cs ih => simpa [earned] using ih
  simpa [he] using k.nPaid_le hπ (cs.map Ev.run) h0 h1

/-- The hole: wins that ask for `c ≤ 0` leave the budget untouched, forever. -/
theorem free_wins_forever {B : ℝ} (h0 : 0 ≤ B) {c : ℝ} (hc : c ≤ 0) (n : ℕ) :
    k.final B (List.replicate n (Ev.run c)) = B ∧ k.paid B (List.replicate n (Ev.run c)) = 0 := by
  have ht : take B c = 0 := by
    unfold take; rw [max_eq_right hc]; exact min_eq_left h0
  induction n with
  | zero => simp [final, paid]
  | succ n ih =>
    simpa [List.replicate_succ, final, paid, step, charged, ht] using ih

end Bucket

/-! ## A price floor proportional to `W̄` vanishes under hog load -/

/-- `W̄ ← (15 W̄ + W_real)/16` with `W_real = 0`: a tier that only runs `φ ≤ 0` tasks
(the code samples `max(φ, 0)`). -/
noncomputable def ewmaZero (w : ℝ) : ℝ := (15 * w + 0) / 16

theorem ewmaZero_iter (n : ℕ) (w : ℝ) : ewmaZero^[n] w = (15 / 16) ^ n * w := by
  induction n generalizing w with
  | zero => simp
  | succ n ih =>
    rw [Function.iterate_succ_apply, ih, ewmaZero, pow_succ]; ring

/-- v1 price (eq. single-unit-payment) against a runner-up with `φ_j ≤ 0`: at most `W̄`. -/
theorem payment_le_wbar {δ W φj : ℝ} {mj mi : ℕ} (hδ0 : 0 ≤ δ) (hδ1 : δ ≤ 1) (hW : 0 ≤ W)
    (hφ : φj ≤ 0) : payment δ W φj mj mi ≤ W := by
  unfold payment
  have h1 : δ ^ mj * W ≤ W := mul_le_of_le_one_left hW (pow_le_one₀ hδ0 hδ1)
  have h2 : 0 ≤ δ ^ mi * W := mul_nonneg (pow_nonneg hδ0 _) hW
  nlinarith

/-- v2 critical price when every rival bid is `≤ 0`: also at most `W̄`. -/
theorem price_le_wbar {δ W : ℝ} {ι : Type*} [DecidableEq ι] (hδ0 : 0 ≤ δ) (hδ1 : δ ≤ 1)
    (hW : 0 ≤ W) {S : Finset ι} {b : ι → Bid} {i : ι}
    (hb : ∀ j ∈ S, j ≠ i → (b j).e ≤ 0) : price δ W S b i ≤ W := by
  have hr : rival δ W S b i ≤ W := by
    refine (Finset.fold_max_le _).mpr ⟨le_rfl, fun j hj => ?_⟩
    obtain ⟨hji, hjS⟩ := Finset.mem_erase.mp hj
    have := hb j hjS hji
    unfold Bid.score
    nlinarith [mul_le_of_le_one_left hW (pow_le_one₀ (n := (b j).m) hδ0 hδ1)]
  unfold price
  nlinarith [mul_nonneg (pow_nonneg hδ0 (b i).m) hW]

/-- No floor tied to `W̄`: after enough hog-only quanta the v1 price is below any `π > 0`. -/
theorem wbar_floor_vanishes {δ W₀ φj : ℝ} {mj mi : ℕ} (hδ0 : 0 ≤ δ) (hδ1 : δ ≤ 1)
    (hW : 0 ≤ W₀) (hφ : φj ≤ 0) {π : ℝ} (hπ : 0 < π) :
    ∃ N, ∀ n ≥ N, payment δ (ewmaZero^[n] W₀) φj mj mi < π := by
  have ht : Filter.Tendsto (fun n : ℕ => (15 / 16 : ℝ) ^ n * W₀) Filter.atTop (nhds 0) := by
    simpa using (tendsto_pow_atTop_nhds_zero_of_lt_one (by norm_num) (by norm_num)).mul_const W₀
  obtain ⟨N, hN⟩ := Filter.eventually_atTop.mp (ht.eventually (gt_mem_nhds hπ))
  refine ⟨N, fun n hn => ?_⟩
  rw [ewmaZero_iter]
  have hWn : 0 ≤ (15 / 16 : ℝ) ^ n * W₀ := mul_nonneg (by positivity) hW
  exact lt_of_le_of_lt (payment_le_wbar hδ0 hδ1 hWn hφ) (hN n hn)

/-! ## v2 closes the hole -/

namespace Bucket

variable (k : Bucket)

/-- Every run in the trace asks for `c` with `π ≤ c ≤ B` at that moment, which is what a
v2 win does: `c = p + c_κ m ≥ c_κ m ≥ π` (`v2_charge_ge_cost`) and `c < B`
(`v2_budget_feasible`). -/
def V2Trace (π : ℝ) : ℝ → List Ev → Prop
  | _, [] => True
  | B, .sleep Δ :: es => V2Trace π (k.step B (.sleep Δ)) es
  | B, .run c :: es => (π ≤ c ∧ c ≤ B) ∧ V2Trace π (k.step B (.run c)) es

/-- Number of runs (won slots) in a trace. -/
def runs : List Ev → ℕ
  | [] => 0
  | .sleep _ :: es => runs es
  | .run _ :: es => runs es + 1

theorem nPaid_eq_runs {π : ℝ} (hπ : 0 ≤ π) : ∀ {B : ℝ} (es : List Ev),
    k.V2Trace π B es → k.nPaid π B es = runs es
  | _, [], _ => rfl
  | B, .sleep Δ :: es, h => by
    simp only [nPaid, runs]; exact nPaid_eq_runs hπ es h
  | B, .run c :: es, h => by
    have hc : π ≤ take B c := by
      unfold take; rw [max_eq_left (hπ.trans h.1.1), min_eq_left h.1.2]; exact h.1.1
    simp only [nPaid, runs, ite_eq_left hc]
    rw [nPaid_eq_runs hπ es h.2]; ring

/-- v2: a task wins at most `(B₀ + sleep credit)/π` slots, whatever `W̄` and its
rivals do; with no sleep, at most `B₀/π`. -/
theorem v2_wins_le {π B : ℝ} (hπ : 0 < π) (h0 : 0 ≤ B) (h1 : B ≤ k.Bmax) (es : List Ev)
    (h : k.V2Trace π B es) : (runs es : ℝ) ≤ (B + k.earned es) / π := by
  rw [← k.nPaid_eq_runs hπ.le es h]
  exact k.nPaid_le hπ es h0 h1

/-! ## How much CPU time a budget funds

If a run is charged per unit of time, `c = χ · t`, the budget is a bandwidth limit. -/

/-- Total sleep in a trace. -/
noncomputable def slept : List Ev → ℝ
  | [] => 0
  | .sleep Δ :: es => max Δ 0 + slept es
  | .run _ :: es => slept es

/-- Total charge asked for in a trace. -/
def asked : List Ev → ℝ
  | [] => 0
  | .sleep _ :: es => asked es
  | .run c :: es => c + asked es

theorem earned_le : ∀ es : List Ev, k.earned es ≤ k.ρ * slept es
  | [] => by simp [earned, slept]
  | .sleep Δ :: es => by
    have h1 := earned_le es
    have h2 : k.credit Δ ≤ k.ρ * max Δ 0 := mul_le_mul_of_nonneg_left (min_le_left _ _) k.ρ_nonneg
    simp only [earned, slept]; linarith
  | .run _ :: es => by simpa [earned, slept] using earned_le es

theorem paid_eq_asked : ∀ {B : ℝ} (es : List Ev), k.V2Trace 0 B es → k.paid B es = asked es
  | _, [], _ => rfl
  | B, .sleep Δ :: es, h => by simpa [paid, asked, charged] using paid_eq_asked es h
  | B, .run c :: es, h => by
    have ht : take B c = c := by unfold take; rw [max_eq_left h.1.1, min_eq_left h.1.2]
    simp only [paid, asked, charged, ht]
    rw [paid_eq_asked es h.2]

/-- Funded CPU time `R` (charged `χ` per unit) is at most `(B₀ + ρ · S)/χ` for total sleep
`S`: a burst of `B₀/χ`, then `ρ/χ` of CPU time per unit of sleep. -/
theorem funded_time_le {χ B R : ℝ} (hχ : 0 < χ) (h0 : 0 ≤ B) (h1 : B ≤ k.Bmax) (es : List Ev)
    (h : k.V2Trace 0 B es) (hR : asked es = χ * R) : R ≤ (B + k.ρ * slept es) / χ := by
  rw [le_div_iff₀ hχ]
  have := k.paid_le es h0 h1
  rw [k.paid_eq_asked es h] at this
  linarith [k.earned_le es]

end Bucket

/-- The current constants (`REPLENISH_DIV = 6·10⁶`, `c_P = 1024`, `Q = 20` ms, in ns): the
weight sets the ratio `ρ/χ`.  For nice 0 (`w = 100`) it is `125/384 ≈ 0.33` ns of P time
per ns of sleep, a duty cycle of `125/509 ≈ 25 %`. -/
theorem nice0_duty :
    ((100 : ℝ) / (6 * 10 ^ 6)) / (1024 / (20 * 10 ^ 6)) = 125 / 384 ∧
      (125 / 384 : ℝ) / (1 + 125 / 384) = 125 / 509 := by
  constructor <;> norm_num

/-- A run that asks for `c` with `π ≤ c ≤ B` (a v2 win) is counted by `nPaid π`. -/
theorem v2_win_counts {B c π : ℝ} (hπc : π ≤ c) (hcB : c ≤ B) (hπ : 0 ≤ π) :
    π ≤ Bucket.take B c := by
  unfold Bucket.take
  rw [max_eq_left (hπ.trans hπc), min_eq_left hcB]; exact hπc

end A1349.V2

end
