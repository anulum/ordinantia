/-
SPDX-License-Identifier: AGPL-3.0-or-later
Commercial license available
© Concepts 1996–2026 Miroslav Šotek. All rights reserved.
© Code 2020–2026 Miroslav Šotek. All rights reserved.
ORCID: 0009-0009-3560-0851
Contact: www.anulum.li | protoscience@anulum.li
ORDINANTIA — replay contract checks
SPDX-FileCopyrightText: 1996-2026 Miroslav Šotek <protoscience@anulum.li> (concepts)
SPDX-FileCopyrightText: 2020-2026 Miroslav Šotek <protoscience@anulum.li> (code)
-/
import Replay

/-!
# The replay contract

Check the claims that the execution model uses even when a change
still type checks in the proof module. These examples also keep each
transition available with the original preconditions.
-/

open Ordinantia

section Steps

variable {d a : List Nat} {n : Nat} {pending : Bool}

example : Reachable [] [] true false := .initial

example : Reachable d a true false → n ∉ d → Reachable (d ++ [n]) a true true :=
  Reachable.flush

example : Reachable (d ++ [n]) a true true → Reachable (d ++ [n]) (a ++ [n]) true false :=
  Reachable.applyLast

example : Reachable d a true pending → Reachable d [] false pending :=
  Reachable.crash

example : Reachable d [] false pending → Reachable d d true false :=
  Reachable.recover

end Steps

section Claims

variable {d a : List Nat} {online pending : Bool}

example (h : Reachable d a online pending) :
    d.Nodup ∧ (if online then (if pending then ∃ n, d = a ++ [n] else a = d) else a = []) :=
  shape h

example (h : Reachable d a online pending) :
    a <+: d ∧ a.Nodup ∧ (online = true → pending = false → a = d) :=
  replaySafety h

end Claims

/-- info: 'Ordinantia.shape' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms Ordinantia.shape

/-- info: 'Ordinantia.replaySafety' depends on axioms: [propext, Quot.sound] -/
#guard_msgs in
#print axioms Ordinantia.replaySafety
