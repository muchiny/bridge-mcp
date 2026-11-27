pub mod apps;
pub mod completion_provider;
pub mod elicitation;
pub mod history;
#[cfg(test)]
mod injection_sweep;
mod instructions;
mod local_paths;
pub mod logger;
pub mod meta_tools;
pub mod notifications;
pub mod progress;
pub mod prompt_registry;
pub mod prompts;
pub mod protocol;
pub mod refusals;
pub mod registry;
pub mod request_meta;
pub mod request_state;
pub mod resource_registry;
pub mod resources;
mod server;
pub mod session_context;
pub mod standard_tool;
pub mod subscriptions;
pub mod task_policy;
pub mod tool_handlers;
pub mod transport;

pub use history::{CommandHistory, HistoryConfig, HistoryEntry};
pub use logger::McpLogger;
pub use prompt_registry::{PromptRegistry, create_default_prompt_registry};
pub use protocol::*;
pub use registry::{ToolRegistry, create_default_registry};
pub use resource_registry::{ResourceRegistry, create_default_resource_registry};
pub(crate) use server::SDK_LOG_CEILING;
pub use server::{BridgeHandler, CallerOf, McpServer};

// Re-export utils functions for fuzzing
#[doc(hidden)]
pub use tool_handlers::utils::{shell_escape, validate_path};
