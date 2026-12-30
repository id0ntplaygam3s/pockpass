// The marker every rejection in the crypto core implements.
//
// DRAFT (Phase 2). The vector harness has to tell "this input is refused" apart from "the harness
// hit a bug": both surface as a thrown exception otherwise. The §9 failure-mode table and the
// negative rows of the vector corpora are only meaningful if refusing is a deliberate, typed act
// of the parser, so every parser in this package throws a [Rejection] and the harness counts a
// rejection only when it sees one. Anything else aborts the run instead of being counted.
package pockpass.crypto

/**
 * Base class of every refusal. A parser either produces a value or throws a [Rejection] whose
 * [code] names the spec rule that fired, and the vector harness counts a rejection only when it
 * sees this type.
 */
abstract class Rejection(val code: String) : Exception(code)
