use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::ServerHandler;
use rmcp::model::{
    CallToolRequestParams, GetPromptRequestParams, GetPromptResult, JsonObject, ListPromptsResult,
    ListResourcesResult, ListToolsResult, PaginatedRequestParams, Prompt, PromptMessage,
    ReadResourceRequestParams, ReadResourceResult, Resource, ResourceContents, Role, Tool,
};
use rmcp::transport::stdio;
use rmcp::{ErrorData, RoleServer, ServiceExt};
use serde_json::{json, Value as JsonValue};
use std::sync::Arc;

use super::{schema, transport, worker};

pub(super) const TOOLTEST_TOOL_NAME: &str = "tooltest";
pub(super) const TOOLTEST_TOOL_DESCRIPTION: &str =
    "Run tooltest against an MCP server using the shared tooltest input.";
pub(super) const TOOLTEST_FIX_LOOP_PROMPT_NAME: &str = "tooltest-fix-loop";
pub(super) const TOOLTEST_FIX_LOOP_PROMPT_DESCRIPTION: &str =
    "Guidance for iterating on tooltest failures in MCP servers.";
pub(super) const TOOLTEST_FIX_LOOP_RESOURCE_URI: &str = "tooltest://guides/fix-loop";
const TOOLTEST_FIX_LOOP_RESOURCE_NAME: &str = "tooltest-fix-loop";
const TOOLTEST_FIX_LOOP_RESOURCE_DESCRIPTION: &str =
    "Step-by-step guidance for running tooltest to fix MCP issues.";
/// MCP-served fix-loop guidance. This intentionally assumes the caller is already using MCP, so
/// it does not mention the CLI wrapper.
pub(super) const TOOLTEST_FIX_LOOP_PROMPT_MCP: &str = r#"You are operating via an MCP client and can call MCP tools.
Goal: make the repository's MCP server(s) conform to the MCP spec as exercised by tooltest.

Strategy:
- Keep changes small and compatible. Don't rename tools or change schemas unless required by the spec.
- Work on a small, related subset of tools intended to be used together. Default to testing at most 50 tools at a time, and strongly prefer a smaller group. Use `tool_allowlist` in the tooltest input to enforce this.

How to iterate (MCP-only):
1) Call the `tooltest` tool with a target (stdio or HTTP) and an allowlist.
2) Read the failures, make a focused fix, and re-run.
3) Add/adjust tests when needed to lock in behavior and prevent regressions.

Example tool input (allowlist):
{
  "target": { "stdio": { "command": "<command that starts the repo's MCP server>" } },
  "tool_allowlist": ["foo", "bar"]
}

If you see "state-machine generator failed to reach minimum sequence length", re-run with `lenient_sourcing: true` or provide seed values via `state_machine_config`.

Return a short summary of what you changed and why, plus the final passing tooltest output snippet.
"#;

fn exit_immediately() -> bool {
    std::env::var_os("TOOLTEST_MCP_EXIT_IMMEDIATELY").is_some()
}

fn use_test_transport() -> bool {
    std::env::var_os("TOOLTEST_MCP_TEST_TRANSPORT").is_some()
}

#[derive(Clone, Default)]
pub(super) struct McpServer;

impl McpServer {
    pub(super) fn new() -> Self {
        Self
    }
}

impl ServerHandler for McpServer {
    fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListToolsResult, rmcp::ErrorData>> + Send + '_
    {
        std::future::ready(Ok(ListToolsResult {
            tools: vec![tooltest_tool()],
            ..Default::default()
        }))
    }

    fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<rmcp::model::CallToolResponse, rmcp::ErrorData>>
           + Send
           + '_ {
        let name = request.name;
        let arguments = request.arguments;
        async move {
            if name.as_ref() != TOOLTEST_TOOL_NAME {
                return Err(ErrorData::invalid_params(
                    format!("tool '{name}' not found"),
                    Some(json!({ "available_tools": [TOOLTEST_TOOL_NAME] })),
                ));
            }
            let input = parse_tooltest_input(arguments)?;
            worker::run_tooltest_call(worker::tooltest_worker().await, input)
                .await
                .map(Into::into)
        }
    }

    fn list_prompts(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListPromptsResult, rmcp::ErrorData>> + Send + '_
    {
        std::future::ready(Ok(ListPromptsResult {
            prompts: vec![fix_loop_prompt()],
            ..Default::default()
        }))
    }

    fn get_prompt(
        &self,
        request: GetPromptRequestParams,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<rmcp::model::GetPromptResponse, rmcp::ErrorData>>
           + Send
           + '_ {
        let name = request.name;
        std::future::ready(if name == TOOLTEST_FIX_LOOP_PROMPT_NAME {
            Ok(fix_loop_prompt_result().into())
        } else {
            Err(prompt_not_found_error(&name))
        })
    }

    fn list_resources(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<ListResourcesResult, rmcp::ErrorData>> + Send + '_
    {
        std::future::ready(Ok(ListResourcesResult {
            resources: vec![fix_loop_resource()],
            ..Default::default()
        }))
    }

    fn read_resource(
        &self,
        request: ReadResourceRequestParams,
        _context: rmcp::service::RequestContext<RoleServer>,
    ) -> impl std::future::Future<Output = Result<rmcp::model::ReadResourceResponse, rmcp::ErrorData>>
           + Send
           + '_ {
        let uri = request.uri;
        std::future::ready(if uri == TOOLTEST_FIX_LOOP_RESOURCE_URI {
            Ok(ReadResourceResult::new(vec![fix_loop_resource_contents()]).into())
        } else {
            Err(ErrorData::resource_not_found(
                format!("resource '{uri}' not found"),
                None,
            ))
        })
    }
}

fn tooltest_tool() -> Tool {
    // Workaround: rmcp's schema_for_type generates `nullable` keywords which are not
    // valid in JSON Schema 2020-12. Strip them before returning the schema.
    let mut output_schema = (*schema_for_type::<tooltest_core::RunResult>()).clone();
    schema::strip_nullable_from_object(&mut output_schema);
    Tool::new_with_raw(
        TOOLTEST_TOOL_NAME,
        Some(TOOLTEST_TOOL_DESCRIPTION.into()),
        schema::tooltest_input_schema(),
    )
    .with_raw_output_schema(Arc::new(output_schema))
}

fn fix_loop_prompt() -> Prompt {
    Prompt::new(
        TOOLTEST_FIX_LOOP_PROMPT_NAME,
        Some(TOOLTEST_FIX_LOOP_PROMPT_DESCRIPTION),
        None,
    )
}

fn fix_loop_prompt_result() -> GetPromptResult {
    GetPromptResult::new(vec![PromptMessage::new_text(
        Role::User,
        TOOLTEST_FIX_LOOP_PROMPT_MCP,
    )])
    .with_description(TOOLTEST_FIX_LOOP_PROMPT_DESCRIPTION)
}

fn prompt_not_found_error(name: &str) -> ErrorData {
    ErrorData::invalid_params(
        format!("prompt '{name}' not found"),
        Some(json!({ "available_prompts": [TOOLTEST_FIX_LOOP_PROMPT_NAME] })),
    )
}

fn fix_loop_resource() -> Resource {
    Resource::new(
        TOOLTEST_FIX_LOOP_RESOURCE_URI,
        TOOLTEST_FIX_LOOP_RESOURCE_NAME,
    )
    .with_description(TOOLTEST_FIX_LOOP_RESOURCE_DESCRIPTION)
    .with_mime_type("text/plain")
}

fn fix_loop_resource_contents() -> ResourceContents {
    ResourceContents::TextResourceContents {
        uri: TOOLTEST_FIX_LOOP_RESOURCE_URI.to_string(),
        mime_type: Some("text/plain".to_string()),
        text: TOOLTEST_FIX_LOOP_PROMPT_MCP.to_string(),
        meta: None,
    }
}

fn parse_tooltest_input(
    arguments: Option<JsonObject>,
) -> Result<tooltest_core::TooltestInput, ErrorData> {
    let arguments =
        arguments.ok_or_else(|| ErrorData::invalid_params("tooltest input is required", None))?;
    serde_json::from_value(JsonValue::Object(arguments)).map_err(|error| {
        ErrorData::invalid_params(format!("invalid tooltest input: {error}"), None)
    })
}

pub(super) async fn run_stdio() -> Result<(), String> {
    let exit_immediately = exit_immediately();
    let service = if use_test_transport() {
        let transport = if std::env::var_os("TOOLTEST_MCP_BAD_TRANSPORT").is_some() {
            transport::stdio_bad_transport()
        } else if std::env::var_os("TOOLTEST_MCP_PANIC_TRANSPORT").is_some() {
            transport::stdio_panic_transport()
        } else {
            transport::stdio_test_transport()
        };
        McpServer::new()
            .serve(transport)
            .await
            .map_err(|error| format!("failed to start MCP stdio server: {error}"))?
    } else {
        McpServer::new()
            .serve(stdio())
            .await
            .map_err(|error| format!("failed to start MCP stdio server: {error}"))?
    };
    if exit_immediately {
        if std::env::var_os("TOOLTEST_MCP_PANIC_TRANSPORT").is_some() {
            tokio::task::yield_now().await;
        }
        service
            .cancel()
            .await
            .map_err(|error| format!("MCP stdio server failed: {error}"))?;
        return Ok(());
    }
    service
        .waiting()
        .await
        .map_err(|error| format!("MCP stdio server failed: {error}"))?;
    Ok(())
}
