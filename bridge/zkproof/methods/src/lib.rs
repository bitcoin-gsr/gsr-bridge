//! The guest images: the bridge transition (`BRIDGE_TRANSITION_ELF`, `BRIDGE_TRANSITION_ID`), the Q13 aggregation
//! (`AGGREGATE_ELF`, `AGGREGATE_ID`), and the Shielded CSV module's client step and settlement (`CSV_STEP_*`,
//! `CSV_SETTLE_*`, package csv-guest).
include!(concat!(env!("OUT_DIR"), "/methods.rs"));
