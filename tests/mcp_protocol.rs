//! Integration tests for the protocol types of the application handlers.
//!
//! Requests are read by the SDK, and it writes the envelope of an answer;
//! these tests cover what the handlers build: tool results.

use bridge_mcp::mcp::protocol::{ToolCallResult, ToolContent};
use serde_json::Value;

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
    fn test_tool_result_roundtrip() {
        let original = ToolCallResult::text("Test output".to_string());
        let serialized = serde_json::to_string(&original).unwrap();
        let deserialized: Value = serde_json::from_str(&serialized).unwrap();

        assert!(deserialized["content"].is_array());
        assert_eq!(deserialized["content"][0]["text"], "Test output");
    }
}
