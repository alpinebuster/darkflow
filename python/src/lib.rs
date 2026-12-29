//! Offline-only Python bridge to the same DarkFlow FlowTable and packet decoder
//! used by the original RustiFlow-derived CLI.
#![allow(dead_code)]

#[path = "../../darkflow/src/capture_reader.rs"]
mod capture_reader;
#[path = "../../darkflow/src/flow_key.rs"]
mod flow_key;
#[path = "../../darkflow/src/packet_decoder.rs"]
mod packet_decoder;
#[path = "../../darkflow/src/packet_features.rs"]
mod packet_features;
#[path = "../../darkflow/src/sequence_fields.rs"]
mod sequence_fields;

#[path = "../../darkflow/src/export_profile.rs"]
mod export_profile;
#[path = "../../darkflow/src/flow_table.rs"]
mod flow_table;
mod flows;
mod native_flow;
mod output;
use flows::flow::Flow;

const API_VERSION: u32 = 3;
const FLOW_API_VERSION: u32 = 6;
const MAX_BATCH: usize = 8192;

use pyo3::prelude::*;

#[pymodule]
fn darkflow_native(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add("API_VERSION", API_VERSION)?;
    module.add("FLOW_API_VERSION", FLOW_API_VERSION)?;
    module.add("FEATURE_NAMES", sequence_fields::FEATURE_NAMES.to_vec())?;
    module.add_class::<native_flow::FlowReader>()?;
    module.add_class::<native_flow::FrameReader>()?;
    Ok(())
}
