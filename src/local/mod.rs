//! The local plane: direct RS-485 cables between neighbours.
//!
//! Every cable joins exactly two nodes and has a `Link` of its own, with its own
//! session, so a broken cable affects nobody else. It works without internet.

pub mod frame;
pub mod link;
pub mod wire;
