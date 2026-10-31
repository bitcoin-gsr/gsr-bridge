//! The guest images: the bridge transition (`BRIDGE_TRANSITION_ELF`, `BRIDGE_TRANSITION_ID`) and the Q13 aggregation
//! (`AGGREGATE_ELF`, `AGGREGATE_ID`), and on branch `privacy` the notes module's transition (`NOTES_TRANSITION_ELF`,
//! `NOTES_TRANSITION_ID`).
include!(concat!(env!("OUT_DIR"), "/methods.rs"));
