//! Independently pinned, separately installed witness graphs; no embedded circuits.
use super::*;

pub(crate) fn calculate(documents: &str, prepare: bool) -> Result<Vec<u8>, ZkProofError> {
    let (name, pin, input) = if prepare {
        ("jwt_2k", super::pins::JWT_GRAPH, "jwt_input.json")
    } else {
        ("show", super::pins::SHOW_GRAPH, "show_input.json")
    };
    let graph = Path::new(documents)
        .join("graphs")
        .join(format!("{name}.graph"));
    pinned_asset(&graph, pin)?;
    let input = Path::new(documents).join(input);
    if fs::metadata(&input).map_err(|_| storage_error())?.len() > 1024 * 1024 {
        return Err(ZkProofError::InvalidInput {
            message: "witness_input_size".into(),
        });
    }
    let inputs = fs::read_to_string(input).map_err(|_| storage_error())?;
    let graph = fs::read(graph).map_err(|_| storage_error())?;
    check_cancelled()?;
    let result =
        circom_witnesscalc::calc_witness(&inputs, &graph).map_err(|_| ZkProofError::Proof)?;
    check_cancelled()?;
    Ok(result)
}
