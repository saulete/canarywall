//! The part of canarywall that decides nothing about the network: which paths are decoys, what each
//! one answers and how its keys are signed. The caller brings the clock and the randomness.
pub mod canary;
pub mod catalog;
mod mask;
mod orders;
pub mod patterns;
pub mod prompts;
