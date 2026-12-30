module

public import Mathlib

/-!
# A1349 v3: aged bids

A task that starts to wait at time `a` gets a key `k = a + h`, where the handicap `h` grows with
the service it asks for.  Its bid at time `t` is `(t − a) − h = t − k`: waiting raises every bid
at the same rate.  Within a class (`V3/Liveness.lean`) a CPU takes the highest bid.
-/

@[expose] public section

namespace A1349.V3

/-- `charge()`: `s` units of work in key units, at most `Λ` (`CHARGE_MAX`). -/
noncomputable def charge (Λ κ w₀ w s : ℝ) : ℝ := min Λ (κ * s * w₀ / w)

/-- For work up to a slice `S` the charge is between 0 and that of the slice; it is at most
`κ·w₀/w` per unit of work. -/
theorem charge_bounds {Λ κ S w₀ w s : ℝ} (hΛ : 0 ≤ Λ) (hκ : 0 ≤ κ) (h₀ : 0 ≤ w₀) (hw : 0 < w)
    (hs : 0 ≤ s) (hS : s ≤ S) : 0 ≤ charge Λ κ w₀ w s ∧
      charge Λ κ w₀ w s ≤ charge Λ κ w₀ w S ∧ charge Λ κ w₀ w s ≤ κ * w₀ / w * s :=
  ⟨le_min hΛ (by positivity), by unfold charge; gcongr, (min_le_right _ _).trans_eq (by ring)⟩

/-! ## The key as a budget

`C` is the charge of a full slice, `max (k − t) 0` the task's debt at time `t`. -/

/-- The key after a stint from `T` to `t` that cost `x`: `auction_running` raises the old key `k`
to `T`, `requeue_key()` adds the cost and keeps the result in `[t, t + C]`. -/
noncomputable def requeue (C k T t x : ℝ) : ℝ := max t (min (max k T + x) (t + C))

/-- The budget at time `t`: `C` minus the debt. -/
noncomputable def budget (C k t : ℝ) : ℝ := C - max (k - t) 0

/-- A new key is not in the past and at most `C` ahead. -/
theorem requeue_bounds {C k T t x : ℝ} (hC : 0 ≤ C) :
    t ≤ requeue C k T t x ∧ requeue C k T t x ≤ t + C := by unfold requeue; grind

/-- Waiting refills the budget at rate 1, up to `C`. -/
theorem budget_wait {C k t Δ : ℝ} (hΔ : 0 ≤ Δ) :
    budget C k (t + Δ) = min C (budget C k t + Δ) := by unfold budget; grind

/-- So does running, and a stint takes its cost out of the budget, down to 0. -/
theorem budget_run {C k T t x : ℝ} (hC : 0 ≤ C) : budget C (requeue C k T t x) t =
    max 0 (min C (budget C k T + (t - T) - x)) := by unfold budget requeue; grind

/-- While a task is in debt its bid is its budget, up to the constant `C`. -/
theorem bid_eq_budget {C k t : ℝ} (h : t ≤ k) : t - k = budget C k t - C := by unfold budget; grind

/-- Preemption is neutral while no clamp binds: two stints cost what one stint costs, if the first
charge is not capped and the second stint starts before the key is overdue again. -/
theorem split_eq {C k T₁ t₁ T₂ t₂ x₁ x₂ : ℝ} (ht : t₁ ≤ T₂) (hC : max k T₁ + x₁ ≤ t₁ + C)
    (hT : T₂ ≤ max k T₁ + x₁) :
    requeue C (requeue C k T₁ t₁ x₁) T₂ t₂ x₂ = requeue C k T₁ t₂ (x₁ + x₂) := by unfold requeue; grind

/-- What a queued task with key `k` offers for the CPU at time `t`. -/
def bid (t k : ℝ) : ℝ := t - k

/-- The order of two bids never changes, so a fixed DSQ key runs the auction. -/
theorem bid_le_iff (t k k' : ℝ) : bid t k ≤ bid t k' ↔ k' ≤ k := sub_le_sub_iff_left t

/-- The winner's margin over another task is the difference of the keys, at any time. -/
theorem surplus_static (t k k' : ℝ) : bid t k - bid t k' = k' - k := sub_sub_sub_cancel_left k k' t

/-- Payoff of a task with true key `k` that reports `r`; the best rival has key `R` and the
winner pays that rival's bid. -/
noncomputable def payoff (t k R r : ℝ) : ℝ := if r < R then (t - k) - (t - R) else 0

/-- If the second price is charged, reporting the true handicap is optimal in one round.  The code
charges no price; it measures the service instead of asking for it. -/
theorem truthful (t k R r : ℝ) : payoff t k R r ≤ payoff t k R k := by unfold payoff; grind

/-! ## The order on one server

A queue of `(key, service)` pairs, all present at time `T`, served in list order. -/

/-- Sum of the start times. -/
def totalStart (T : ℝ) : List (ℝ × ℝ) → ℝ
  | [] => 0
  | x :: l => T + totalStart (T + x.2) l

/-- Why short stints get small handicaps: serving `y` before `x` instead of after it changes the
total wait by exactly `y`'s length minus `x`'s. -/
theorem totalStart_swap (x y : ℝ × ℝ) (r : List (ℝ × ℝ)) : ∀ (p : List (ℝ × ℝ)) (T : ℝ),
    totalStart T (p ++ y :: x :: r) = totalStart T (p ++ x :: y :: r) + (y.2 - x.2)
  | [], T => by simp only [List.nil_append, totalStart, add_right_comm T y.2 x.2]; ring
  | z :: p, T => by simp only [List.cons_append, totalStart, totalStart_swap x y r p]; ring

/-- No task's bid is above `B` when its stint ends (`finish − key ≤ B`). -/
def BidsWithin (B : ℝ) (T : ℝ) : List (ℝ × ℝ) → Prop
  | [] => True
  | x :: l => T + x.2 - x.1 ≤ B ∧ BidsWithin B (T + x.2) l

/-- Moving the smallest key to the front keeps the bound. -/
lemma BidsWithin.front {B : ℝ} {x : ℝ × ℝ} (hx : 0 ≤ x.2) {q : List (ℝ × ℝ)} :
    ∀ {p : List (ℝ × ℝ)} {T : ℝ}, (∀ y ∈ p, x.1 ≤ y.1 ∧ 0 ≤ y.2) →
      BidsWithin B T (p ++ x :: q) → BidsWithin B T (x :: (p ++ q))
  | [], _, _, h => h
  | y :: p, T, hp, h => by
    obtain ⟨h1, h2⟩ := front hx (fun z hz => hp z (List.mem_cons_of_mem _ hz)) h.2
    obtain ⟨hk, hs⟩ := hp y List.mem_cons_self
    refine ⟨by linarith, by linarith, ?_⟩
    rwa [add_right_comm] at h2

/-- **Key order is min-max optimal**, for any service times: if some order keeps every bid at
completion within `B`, key order does too.  With `key = a` (FIFO) this is the longest response
time; with `key = a + s`, i.e. `κ = 1`, it is the longest wait before a start. -/
theorem key_order_minmax {B : ℝ} : ∀ {l l' : List (ℝ × ℝ)} {T : ℝ}, l'.Perm l →
    l.Pairwise (·.1 ≤ ·.1) → (∀ x ∈ l, 0 ≤ x.2) → BidsWithin B T l' → BidsWithin B T l
  | [], _, _, _, _, _, _ => trivial
  | x :: l, l', T, hp, hk, hs, h => by
    obtain ⟨p, q, rfl⟩ := List.append_of_mem (hp.mem_iff.mpr List.mem_cons_self)
    have hp' : (p ++ q).Perm l := (List.perm_middle.symm.trans hp).cons_inv
    obtain ⟨hx, hl⟩ := List.pairwise_cons.mp hk
    have h' := h.front (hs x List.mem_cons_self) fun y hy =>
      have hy' := hp'.mem_iff.mp (List.mem_append_left q hy)
      ⟨hx y hy', hs y (List.mem_cons_of_mem _ hy')⟩
    exact ⟨h'.1, key_order_minmax hp' hl (fun y hy => hs y (List.mem_cons_of_mem _ hy)) h'.2⟩

/-- `N` workers that each wait for a tiny stint, wait for a long one and run for `S` complete
`X` cycles per unit of time (`N = X·cycle`, Little's law).  At a fixed `X` the two waits have a
fixed sum: ranking moves time from one to the other. -/
theorem closed_loop {N X Wt Wl S : ℝ} (hX : 0 < X) (h : N = X * (Wt + Wl + S)) :
    Wt + Wl = N / X - S := by
  rw [h, mul_div_cancel_left₀ _ hX.ne']; ring

end A1349.V3

end
