use std::sync::{Arc, Mutex};

use crate::{
    ClientInitializeError, ErrorCode, ErrorData, ServiceError, SessionDriver, SessionError,
    ToolInvocation,
};
use rmcp::model::{
    CallToolResult, ClientJsonRpcMessage, ClientRequest, ContentBlock, InitializeResult,
    JsonRpcMessage, JsonRpcNotification, JsonRpcResponse, JsonRpcVersion2_0, ListToolsRequest,
    PaginatedRequestParams, ServerJsonRpcMessage, ServerResult,
};
use rmcp::transport::Transport;
use serde_json::json;
use tokio::sync::mpsc;
use tokio::sync::Mutex as AsyncMutex;

struct TestTransport {
    requests: Arc<Mutex<Vec<ClientJsonRpcMessage>>>,
    responses: Arc<AsyncMutex<mpsc::UnboundedReceiver<ServerJsonRpcMessage>>>,
    response_tx: mpsc::UnboundedSender<ServerJsonRpcMessage>,
    tool_pages: usize,
    fail_initialize: bool,
    initialize: InitializeResult,
}

impl TestTransport {
    fn new() -> Self {
        let (response_tx, response_rx) = mpsc::unbounded_channel();
        Self {
            requests: Arc::new(Mutex::new(Vec::new())),
            responses: Arc::new(AsyncMutex::new(response_rx)),
            response_tx,
            tool_pages: 1,
            fail_initialize: false,
            initialize: InitializeResult::default(),
        }
    }

    fn new_with_init_failure() -> Self {
        let mut transport = Self::new();
        transport.fail_initialize = true;
        transport
    }

    fn request_log(&self) -> Arc<Mutex<Vec<ClientJsonRpcMessage>>> {
        Arc::clone(&self.requests)
    }
}

impl Transport<rmcp::service::RoleClient> for TestTransport {
    type Error = TransportError;

    fn send(
        &mut self,
        item: ClientJsonRpcMessage,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send + 'static {
        let requests = Arc::clone(&self.requests);
        let response_tx = self.response_tx.clone();
        let message = item.clone();
        if let JsonRpcMessage::Request(request) = &item {
            let response = match &request.request {
                ClientRequest::InitializeRequest(_) => {
                    if self.fail_initialize {
                        return std::future::ready(Err(TransportError("connect")));
                    }
                    Some(init_response(request.id.clone(), self.initialize.clone()))
                }
                ClientRequest::ListToolsRequest(list) => {
                    let page = list
                        .params
                        .as_ref()
                        .and_then(|params| params.cursor.as_ref())
                        .map_or(1, |cursor| cursor.parse::<usize>().unwrap());
                    let mut result = rmcp::model::ListToolsResult::with_all_items(vec![
                        tooltest_test_support::stub_tool(&format!("tool_{page}")),
                    ]);
                    result.next_cursor = (page < self.tool_pages).then(|| (page + 1).to_string());
                    Some(ServerJsonRpcMessage::Response(JsonRpcResponse {
                        jsonrpc: JsonRpcVersion2_0,
                        id: request.id.clone(),
                        result: ServerResult::ListToolsResult(result),
                    }))
                }
                ClientRequest::CallToolRequest(_) => Some(call_tool_response(request.id.clone())),
                _ => None,
            };
            if let Some(response) = response {
                let _ = response_tx.send(response);
            }
        }
        requests.lock().expect("requests").push(message);
        std::future::ready(Ok(()))
    }

    fn receive(&mut self) -> impl std::future::Future<Output = Option<ServerJsonRpcMessage>> {
        let responses = Arc::clone(&self.responses);
        async move {
            let mut receiver = responses.lock().await;
            receiver.recv().await
        }
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[derive(Debug)]
struct TransportError(&'static str);

impl std::fmt::Display for TransportError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for TransportError {}

struct FailingConnectTransport;

impl Transport<rmcp::service::RoleClient> for FailingConnectTransport {
    type Error = TransportError;

    fn send(
        &mut self,
        _item: ClientJsonRpcMessage,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send + 'static {
        std::future::ready(Err(TransportError("connect")))
    }

    fn receive(&mut self) -> impl std::future::Future<Output = Option<ServerJsonRpcMessage>> {
        std::future::ready(None)
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct FailingCallTransport {
    responses: Arc<AsyncMutex<mpsc::UnboundedReceiver<ServerJsonRpcMessage>>>,
    response_tx: mpsc::UnboundedSender<ServerJsonRpcMessage>,
}

impl FailingCallTransport {
    fn new() -> Self {
        let (response_tx, response_rx) = mpsc::unbounded_channel();
        Self {
            responses: Arc::new(AsyncMutex::new(response_rx)),
            response_tx,
        }
    }
}

impl Transport<rmcp::service::RoleClient> for FailingCallTransport {
    type Error = TransportError;

    fn send(
        &mut self,
        item: ClientJsonRpcMessage,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send + 'static {
        let response_tx = self.response_tx.clone();
        async move {
            if let JsonRpcMessage::Request(request) = &item {
                match &request.request {
                    ClientRequest::InitializeRequest(_) => {
                        let _ = response_tx.send(init_response(
                            request.id.clone(),
                            InitializeResult::default(),
                        ));
                        return Ok(());
                    }
                    ClientRequest::CallToolRequest(_) => {
                        return Err(TransportError("call tool"));
                    }
                    _ => {}
                }
            }
            Ok(())
        }
    }

    fn receive(&mut self) -> impl std::future::Future<Output = Option<ServerJsonRpcMessage>> {
        let responses = Arc::clone(&self.responses);
        async move {
            let mut receiver = responses.lock().await;
            receiver.recv().await
        }
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

#[tokio::test]
async fn connect_sends_initialize_and_initialized() {
    let transport = TestTransport::new();
    let requests = transport.request_log();
    let driver = SessionDriver::connect_with_transport(transport)
        .await
        .expect("connect");

    let invocation = ToolInvocation {
        name: "echo".into(),
        arguments: json!({"value": "hello"}).as_object().cloned(),
    };
    let response = driver.call_tool(invocation).await.expect("tool call");

    let requests = requests.lock().expect("requests");
    assert!(matches!(requests[0], JsonRpcMessage::Request(_)));
    assert!(matches!(
        requests[1],
        JsonRpcMessage::Notification(JsonRpcNotification { .. })
    ));
    assert!(matches!(requests[2], JsonRpcMessage::Request(_)));
    assert_eq!(response.is_error, Some(false));
}

#[tokio::test]
async fn tool_listing_follows_cursors_beyond_the_sdk_default() {
    let mut transport = TestTransport::new();
    transport.tool_pages = 1024;
    let driver = SessionDriver::connect_with_transport(transport)
        .await
        .unwrap();
    let tools = driver.list_tools().await.unwrap();
    assert_eq!(tools.len(), 1024);
    assert_eq!(tools[64].name, "tool_65");
    assert_eq!(tools.last().unwrap().name, "tool_1024");
}

#[tokio::test]
async fn tool_listing_rejects_excess_pages_instead_of_truncating() {
    let mut transport = TestTransport::new();
    transport.tool_pages = 1025;
    let driver = SessionDriver::connect_with_transport(transport)
        .await
        .unwrap();
    let Err(SessionError::Service(error)) = driver.list_tools().await else {
        panic!("expected pagination error");
    };
    assert!(matches!(
        *error,
        ServiceError::ListPaginationExceeded { max_pages: 1024 }
    ));
}

#[tokio::test]
async fn malformed_protocol_version_reaches_the_configurable_lint() {
    let mut transport = TestTransport::new();
    transport.initialize.protocol_version = serde_json::from_value(json!("unknown")).unwrap();
    let driver = SessionDriver::connect_with_transport(transport)
        .await
        .expect("connect");
    assert_eq!(driver.server_protocol_version().as_deref(), Some("unknown"));
}

#[tokio::test]
async fn connect_with_transport_reports_error() {
    let result =
        SessionDriver::connect_with_transport(TestTransport::new_with_init_failure()).await;
    assert!(matches!(result, Err(SessionError::Initialize(_))));
}

#[tokio::test]
async fn connect_with_transport_reports_transport_error() {
    let result = SessionDriver::connect_with_transport(FailingConnectTransport).await;
    assert!(result.is_err());
}

#[tokio::test]
async fn call_tool_sends_requests() {
    let transport = TestTransport::new();
    let requests = transport.request_log();
    let driver = SessionDriver::connect_with_transport(transport)
        .await
        .expect("connect");

    let invocations = vec![
        ToolInvocation {
            name: "one".into(),
            arguments: json!({"a": 1}).as_object().cloned(),
        },
        ToolInvocation {
            name: "two".into(),
            arguments: json!({"b": 2}).as_object().cloned(),
        },
    ];
    for invocation in invocations {
        let response = driver.call_tool(invocation).await.expect("call tool");
        assert_eq!(response.is_error, Some(false));
    }

    let requests = requests.lock().expect("requests");
    assert!(requests
        .iter()
        .any(|message| matches!(message, JsonRpcMessage::Request(_))));
}

#[tokio::test]
async fn call_tool_reports_call_error() {
    let transport = FailingCallTransport::new();
    let driver = SessionDriver::connect_with_transport(transport)
        .await
        .expect("connect");

    let invocation = ToolInvocation {
        name: "fail".into(),
        arguments: json!({"a": 1}).as_object().cloned(),
    };
    let result = driver.call_tool(invocation).await;

    assert!(matches!(result, Err(SessionError::Service(_))));
}

#[cfg(coverage)]
#[tokio::test]
async fn connect_stdio_stub_returns_error() {
    let config = crate::StdioConfig::new("mcp-server").expect("stdio config");
    let result = SessionDriver::connect_stdio(&config).await;
    assert!(matches!(result, Err(SessionError::Transport(_))));
}

#[cfg(coverage)]
#[tokio::test]
async fn connect_stdio_applies_cwd() {
    let cwd = std::env::current_dir().expect("cwd");
    let mut config = crate::StdioConfig::new("mcp-server").expect("stdio config");
    config.cwd = Some(cwd.to_string_lossy().to_string());
    let result = SessionDriver::connect_stdio(&config).await;
    assert!(matches!(result, Err(SessionError::Transport(_))));
}

#[cfg(coverage)]
#[tokio::test]
async fn connect_stdio_attempts_child_process_spawn() {
    let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".to_string());
    let mut config = crate::StdioConfig::new(shell).expect("stdio config");
    config.args = vec!["-c".to_string(), "exit 0".to_string()];
    let result = SessionDriver::connect_stdio(&config).await;
    assert!(matches!(
        result,
        Err(SessionError::Transport(_))
            | Err(SessionError::Service(_))
            | Err(SessionError::Initialize(_))
    ));
}

#[cfg(coverage)]
#[tokio::test]
async fn connect_http_reports_error_for_invalid_url() {
    let mut config = crate::HttpConfig::new("http://127.0.0.1:0/mcp").expect("http config");
    config.auth_token = Some("Bearer token".to_string());
    let result = SessionDriver::connect_http(&config).await;
    assert!(result.is_err());
}

#[cfg(coverage)]
#[tokio::test]
async fn connect_http_reports_error_without_auth_token() {
    let config = crate::HttpConfig::new("http://127.0.0.1:0/mcp").expect("http config");
    let result = SessionDriver::connect_http(&config).await;
    assert!(result.is_err());
}

#[cfg(coverage)]
#[tokio::test]
async fn connect_http_reports_error_with_raw_token() {
    let mut config = crate::HttpConfig::new("http://127.0.0.1:0/mcp").expect("http config");
    config.auth_token = Some("token".to_string());
    let result = SessionDriver::connect_http(&config).await;
    assert!(result.is_err());
}

#[cfg(coverage)]
#[tokio::test]
async fn connect_http_reports_error_with_local_server() {
    let router = axum::Router::new().route(
        "/mcp",
        axum::routing::post(|| async { axum::http::StatusCode::FORBIDDEN }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await;
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let config = crate::HttpConfig::new(format!("http://{addr}/mcp")).expect("http config");
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        SessionDriver::connect_http(&config),
    )
    .await
    .expect("connect timeout");
    assert!(matches!(result, Err(SessionError::Initialize(_))));

    let _ = shutdown_tx.send(());
    handle.await.expect("server");
}

#[test]
fn session_error_from_variants() {
    let error = SessionError::from(ClientInitializeError::Cancelled);
    assert!(matches!(error, SessionError::Initialize(_)));

    let error = SessionError::from(ServiceError::TransportClosed);
    assert!(matches!(error, SessionError::Service(_)));

    let error = SessionError::from(std::io::Error::other("io"));
    assert!(matches!(error, SessionError::Transport(_)));
}

#[test]
fn session_error_source_reports_inner_errors() {
    use std::error::Error as _;

    let error = SessionError::from(ClientInitializeError::Cancelled);
    assert!(error.source().is_some());

    let error = SessionError::from(ServiceError::TransportClosed);
    assert!(error.source().is_some());

    let error = SessionError::from(std::io::Error::other("io"));
    assert!(error.source().is_some());
}

#[test]
fn error_data_constants_round_trip() {
    let error = ErrorData::new(ErrorCode::INVALID_REQUEST, "nope", None);
    assert_eq!(error.code, ErrorCode::INVALID_REQUEST);
    assert_eq!(error.message.as_ref(), "nope");
}

#[tokio::test]
async fn test_transport_unhandled_request_and_close() {
    let mut transport = TestTransport::new();
    let request = ClientJsonRpcMessage::request(
        ClientRequest::ListToolsRequest(ListToolsRequest {
            method: Default::default(),
            params: Some(PaginatedRequestParams::default()),
            extensions: Default::default(),
        }),
        rmcp::model::NumberOrString::Number(99),
    );
    let _ = transport.send(request).await;
    transport.close().await.expect("close");
}

fn call_tool_response(id: rmcp::model::RequestId) -> ServerJsonRpcMessage {
    let result = CallToolResult::success(vec![ContentBlock::text("ok")]);
    ServerJsonRpcMessage::Response(JsonRpcResponse {
        jsonrpc: JsonRpcVersion2_0,
        id,
        result: ServerResult::CallToolResult(result),
    })
}

fn init_response(id: rmcp::model::RequestId, result: InitializeResult) -> ServerJsonRpcMessage {
    ServerJsonRpcMessage::Response(JsonRpcResponse {
        jsonrpc: JsonRpcVersion2_0,
        id,
        result: ServerResult::InitializeResult(result),
    })
}
