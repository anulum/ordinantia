/-
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — replay invariants
SPDX-FileCopyrightText: 1996-2026 Miroslav Šotek <protoscience@anulum.li> (concepts)
SPDX-FileCopyrightText: 2020-2026 Miroslav Šotek <protoscience@anulum.li> (code)
-/
/-!
# Durable log replay

Projection of the write-ahead log in `ordinantia.model_check`.
Indices are the durable list, applied list, online flag and pending flag.
An append carries the freshness obligation for the next sequence number.
Unrelated item transitions leave this projection unchanged.
-/

namespace Ordinantia

inductive Reachable : List Nat → List Nat → Bool → Bool → Prop where
  | initial : Reachable [] [] true false
  | flush {d a n} : Reachable d a true false → n ∉ d →
      Reachable (d ++ [n]) a true true
  | applyLast {d a n} : Reachable (d ++ [n]) a true true →
      Reachable (d ++ [n]) (a ++ [n]) true false
  | crash {d a pending} : Reachable d a true pending → Reachable d [] false pending
  | recover {d pending} : Reachable d [] false pending → Reachable d d true false

/-- A pending online log is exactly one durable entry ahead. -/
theorem shape {d a online pending} (h : Reachable d a online pending) :
    d.Nodup ∧ (if online then (if pending then ∃ n, d = a ++ [n] else a = d) else a = []) := by
  induction h with
  | initial => simp
  | flush prev fresh ih =>
    refine ⟨List.nodup_append.mpr ⟨ih.1, by simp, ?_⟩, ?_⟩
    · intro x hx y hy
      simp at hy
      subst y
      exact fun eq => fresh (eq ▸ hx)
    · have eq := ih.2
      simp at eq
      simp [eq]
  | applyLast prev ih =>
    obtain ⟨n, heq⟩ := ih.2
    simp at heq
    exact ⟨ih.1, by simp [heq.1, heq.2]⟩
  | crash prev ih => exact ⟨ih.1, rfl⟩
  | recover prev ih => exact ⟨ih.1, rfl⟩

/-- Every applied log is a duplicate-free prefix, including during a crash. -/
theorem replaySafety {d a online pending} (h : Reachable d a online pending) :
    a <+: d ∧ a.Nodup ∧ (online = true → pending = false → a = d) := by
  obtain ⟨unique, alignment⟩ := shape h
  have pre : a <+: d := by
    cases online <;> cases pending <;> simp at alignment
    · simp [alignment]
    · simp [alignment]
    · simp [alignment]
    · obtain ⟨n, eq⟩ := alignment
      rw [eq]
      exact List.prefix_append _ _
  refine ⟨pre, unique.sublist pre.sublist, ?_⟩
  intro onLine idle
  simpa [onLine, idle] using alignment

end Ordinantia
