//! Integration tests for the protocol types of the application handlers.
//!
//! Requests are read by the SDK; these tests cover what the handlers build:
//! responses, errors and tool results.

use bridge_mcp::mcp::protocol::{JsonRpcError, JsonRpcResponse, ToolCallResult, ToolContent};
use serde_json::{Value, json};

// =============================================================================
// Response Builder Tests
// =============================================================================

mod response_builders {
    use super::*;

    #[test]
    fn test_success_response_structure() {
        let response = JsonRpcResponse::success(Some(json!(1)), json!({"data": "value"}));

        assert_eq!(response.jsonrpc, "2.0");
        assert_eq!(response.id, Some(json!(1)));
        assert!(response.result.is_some());
        assert!(response.error.is_none());
    }

    #[test]
    fn test_error_response_structure() {
        let error = JsonRpcError::invalid_params("unknown tool");
        let response = JsonRpcResponse::error(Some(json!(1)), error);

        assert_eq!(response.jsonrpc, "2.0");
        assert_eq!(response.id, Some(json!(1)));
        assert!(response.result.is_none());
        assert!(response.error.is_some());
    }

    #[test]
    fn test_success_response_serializes_correctly() {
        let response = JsonRpcResponse::success(Some(json!(42)), json!({"status": "ok"}));
        let serialized = serde_json::to_value(&response).unwrap();

        assert_eq!(serialized["jsonrpc"], "2.0");
        assert_eq!(serialized["id"], 42);
        assert_eq!(serialized["result"]["status"], "ok");
        assert!(serialized.get("error").is_none());
    }

    #[test]
    fn test_error_response_serializes_correctly() {
        let error = JsonRpcError::invalid_params("Missing host parameter");
        let response = JsonRpcResponse::error(Some(json!(1)), error);
        let serialized = serde_json::to_value(&response).unwrap();

        assert_eq!(serialized["jsonrpc"], "2.0");
        assert_eq!(serialized["id"], 1);
        assert_eq!(serialized["error"]["code"], -32602);
        assert!(
            serialized["error"]["message"]
                .as_str()
                .unwrap()
                .contains("Missing host")
        );
        assert!(serialized.get("result").is_none());
    }
}

// =============================================================================
// Error Code Tests
// =============================================================================

mod error_codes {
    use super::*;

    const INVALID_PARAMS: i32 = -32602;

    #[test]
    fn test_invalid_params_has_correct_code() {
        let error = JsonRpcError::invalid_params("host is required");

        assert_eq!(error.code, INVALID_PARAMS);
        assert!(error.message.contains("host is required"));
    }
}

// =============================================================================
// Tool Call Result Tests
// =============================================================================

mod tool_call_results {
    use super::*;

    #[test]
    fn test_text_result_structure() {
        let result = ToolCallResult::text("Command output here".to_string());

        assert!(!result.content.is_empty());
        assert!(result.is_error.is_none());

        match &result.content[0] {
            ToolContent::Text { text } => {
                assert_eq!(text, "Command output here");
            }
            _ => panic!("Expected Text content"),
        }
    }

    #[test]
    fn test_error_result_structure() {
        let result = ToolCallResult::error("Connection failed".to_string());

        assert!(!result.content.is_empty());
        assert_eq!(result.is_error, Some(true));

        match &result.content[0] {
            ToolContent::Text { text } => {
                assert!(text.contains("Connection failed"));
            }
            _ => panic!("Expected Text content"),
        }
    }

    #[test]
    fn test_text_result_serializes_correctly() {
        let result = ToolCallResult::text("Hello".to_string());
        let serialized = serde_json::to_value(&result).unwrap();

        assert!(serialized["content"].is_array());
        let content = serialized["content"].as_array().unwrap();
        assert_eq!(content.len(), 1);
        assert_eq!(content[0]["type"], "text");
        assert_eq!(content[0]["text"], "Hello");
    }

    #[test]
    fn test_error_result_serializes_with_is_error_flag() {
        let result = ToolCallResult::error("Error message".to_string());
        let serialized = serde_json::to_value(&result).unwrap();

        assert_eq!(serialized["isError"], true);
    }
}

// =============================================================================
// Roundtrip Tests (Parse -> Serialize -> Parse)
// =============================================================================

mod roundtrip {
    use super::*;

    #[test]
    fn test_response_roundtrip() {
        let original = JsonRpcResponse::success(Some(json!(123)), json!({"key": "value"}));
        let serialized = serde_json::to_string(&original).unwrap();
        let deserialized: Value = serde_json::from_str(&serialized).unwrap();

        assert_eq!(deserialized["jsonrpc"], "2.0");
        assert_eq!(deserialized["id"], 123);
        assert_eq!(deserialized["result"]["key"], "value");
    }

    #[test]
    fn test_tool_result_roundtrip() {
        let original = ToolCallResult::text("Test output".to_string());
        let serialized = serde_json::to_string(&original).unwrap();
        let deserialized: Value = serde_json::from_str(&serialized).unwrap();

        assert!(deserialized["content"].is_array());
        assert_eq!(deserialized["content"][0]["text"], "Test output");
    }
}
