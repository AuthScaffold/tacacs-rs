use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tacacsrs_ipc::proto;
use tacacsrs_ipc::proto::tacacs_agent_server::TacacsAgent;
use tacacsrs_protocol::operations::PapAuthenticationOperation;
use tokio::sync::{oneshot, Mutex};
use tonic::{Request, Response, Status};

use crate::controller;
use crate::controller::tacacs_agent_mock_controller_server::TacacsAgentMockController;
use crate::policy::{EmulatorPolicy, EmulatorResponse, IpcRpc, ResponseBody};
use crate::protocol::{
    accounting_fields, accounting_response, authorization_fields, authorization_response,
    pap_unsupported_error, service_error,
};
use crate::state::{EmulatorState, EvaluatedDecision};

#[derive(Clone)]
/// Emulated implementation of the TACACS+ agent gRPC service.
///
/// Each RPC captures the request and evaluates the active OPA/Rego policy. The
/// request becomes policy `input`. The RPC returns the configured response or a
/// gRPC status error.
pub(crate) struct AgentService {
    pub(crate) state: Arc<Mutex<EmulatorState>>,
}

impl AgentService {
    async fn evaluate(
        &self,
        rpc: IpcRpc,
        fields: BTreeMap<String, Value>,
    ) -> Result<Option<EvaluatedDecision>, Status> {
        let decision = {
            let mut state = self.state.lock().await;
            state.record_and_evaluate(rpc, &fields)?
        };
        log_decision(rpc, fields.get("command"), decision.as_ref());
        if let Some(decision) = &decision {
            if let Some(delay_ms) = decision.delay_ms {
                tracing::info!(
                    event = "emulator.response.delayed",
                    rpc = %rpc,
                    delay_ms,
                    "Delaying IPC emulator response"
                );
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
            }
        }
        Ok(decision)
    }
}

#[tonic::async_trait]
impl TacacsAgent for AgentService {
    async fn authenticate_pap(
        &self,
        request: Request<proto::PapAuthenticationRequest>,
    ) -> Result<Response<proto::PapAuthenticationReply>, Status> {
        let _request = PapAuthenticationOperation::try_from(request.into_inner())
            .map_err(|error| Status::invalid_argument(error.to_string()))?;
        Ok(Response::new(proto::PapAuthenticationReply {
            result: Some(proto::pap_authentication_reply::Result::Error(
                pap_unsupported_error().into(),
            )),
        }))
    }

    async fn accounting(
        &self,
        request: Request<proto::AccountingRequest>,
    ) -> Result<Response<proto::AccountingReply>, Status> {
        let fields = accounting_fields(&request.into_inner());
        log_request(IpcRpc::Accounting, &fields);
        let Some(decision) = self.evaluate(IpcRpc::Accounting, fields).await? else {
            return Err(Status::not_found(
                "IPC emulator policy returned no Accounting decision for this request",
            ));
        };
        match decision.response {
            EmulatorResponse::Response(response) => {
                log_response(IpcRpc::Accounting, &response);
                Ok(Response::new(proto::AccountingReply {
                    result: Some(proto::accounting_reply::Result::Response(
                        accounting_response(response)?.into(),
                    )),
                }))
            }
            EmulatorResponse::Error(error) => {
                log_error_response(IpcRpc::Accounting, &error);
                Ok(Response::new(proto::AccountingReply {
                    result: Some(proto::accounting_reply::Result::Error(
                        service_error(error).into(),
                    )),
                }))
            }
        }
    }

    async fn authorization(
        &self,
        request: Request<proto::AuthorizationRequest>,
    ) -> Result<Response<proto::AuthorizationReply>, Status> {
        let fields = authorization_fields(&request.into_inner());
        log_request(IpcRpc::Authorization, &fields);
        let command_display = fields
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("<unknown>")
            .to_owned();
        let response = match self.evaluate(IpcRpc::Authorization, fields).await? {
            Some(decision) => decision.response,
            None => EmulatorResponse::Response(ResponseBody {
                server: "ipc-emulator".to_owned(),
                status: "Fail".to_owned(),
                server_message: format!(
                    "authorization policy returned no decision (undefined) for command \
                     {command_display}"
                ),
                data: String::new(),
                args: Vec::new(),
            }),
        };
        match response {
            EmulatorResponse::Response(response) => {
                log_response(IpcRpc::Authorization, &response);
                Ok(Response::new(proto::AuthorizationReply {
                    result: Some(proto::authorization_reply::Result::Response(
                        authorization_response(response)?.into(),
                    )),
                }))
            }
            EmulatorResponse::Error(error) => {
                log_error_response(IpcRpc::Authorization, &error);
                Ok(Response::new(proto::AuthorizationReply {
                    result: Some(proto::authorization_reply::Result::Error(
                        service_error(error).into(),
                    )),
                }))
            }
        }
    }
}

fn log_request(rpc: IpcRpc, fields: &BTreeMap<String, Value>) {
    tracing::info!(
        event = "emulator.request.received",
        rpc = %rpc,
        summary = %request_summary(fields),
        "Received IPC emulator request"
    );
    tracing::debug!(
        event = "emulator.request.fields",
        rpc = %rpc,
        fields = %json_object(fields),
        "Decoded IPC emulator request fields"
    );
}

fn log_decision(rpc: IpcRpc, command: Option<&Value>, decision: Option<&EvaluatedDecision>) {
    if let Some(decision) = decision {
        tracing::info!(
            event = "emulator.policy.decision",
            rpc = %rpc,
            decision = %response_summary(&decision.response),
            "Evaluated IPC emulator policy decision"
        );
    } else {
        let command = command.map_or_else(|| "<none>".to_owned(), json_value);
        tracing::warn!(
            event = "emulator.policy.undefined",
            rpc = %rpc,
            command = %command,
            "IPC emulator policy returned no decision"
        );
    }
}

fn log_response(rpc: IpcRpc, response: &ResponseBody) {
    tracing::info!(
        event = "emulator.response.sent",
        rpc = %rpc,
        status = %response.status,
        server = %display_text(&response.server),
        server_message = %display_text(&response.server_message),
        "Returning IPC emulator response"
    );
    if !response.args.is_empty() {
        tracing::debug!(
            rpc = %rpc,
            args = %authorization_args_summary(response),
            "Returning IPC emulator authorization arguments"
        );
    }
}

fn log_error_response(rpc: IpcRpc, error: &crate::policy::ErrorBody) {
    tracing::warn!(
        event = "emulator.response.service_error",
        rpc = %rpc,
        retriable = error.retriable,
        server = %display_text(&error.server),
        error_message = %display_text(&error.message),
        "Returning IPC emulator service error"
    );
}

fn request_summary(fields: &BTreeMap<String, Value>) -> String {
    [
        "user",
        "port",
        "remote_address",
        "privilege_level",
        "command",
        "command_arguments",
    ]
    .into_iter()
    .filter_map(|key| {
        fields
            .get(key)
            .map(|value| format!("{key}={}", json_value(value)))
    })
    .collect::<Vec<_>>()
    .join(" ")
}

fn response_summary(response: &EmulatorResponse) -> String {
    match response {
        EmulatorResponse::Response(body) => {
            format!("response: status={} server={}", body.status, display_text(&body.server))
        }
        EmulatorResponse::Error(body) => format!(
            "service error: retriable={} server={} message={}",
            body.retriable,
            display_text(&body.server),
            display_text(&body.message)
        ),
    }
}

fn authorization_args_summary(response: &ResponseBody) -> String {
    response
        .args
        .iter()
        .map(|arg| {
            format!(
                "{}{}={}",
                if arg.mandatory {
                    "!"
                } else {
                    ""
                },
                arg.name,
                display_text(&arg.value)
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn json_object(fields: &BTreeMap<String, Value>) -> String {
    serde_json::to_string(fields).unwrap_or_else(|error| format!("<json encode failed: {error}>"))
}

fn json_value(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|error| format!("<json encode failed: {error}>"))
}

fn display_text(value: &str) -> String {
    if value.is_empty() {
        "<empty>".to_owned()
    } else {
        json_value(&Value::String(value.to_owned()))
    }
}

#[derive(Clone)]
/// Mock-controller gRPC service used by external integration test runners.
///
/// Replaces the policy, resets state, inspects requests, and stops the emulator.
/// All operations use the same in-memory emulator state.
pub(crate) struct ControllerService {
    pub(crate) state: Arc<Mutex<EmulatorState>>,
    pub(crate) shutdown_sender: Arc<Mutex<Option<oneshot::Sender<()>>>>,
}

#[tonic::async_trait]
impl TacacsAgentMockController for ControllerService {
    async fn load_policy(
        &self,
        request: Request<controller::LoadPolicyRequest>,
    ) -> Result<Response<controller::LoadPolicyReply>, Status> {
        let request = request.into_inner();
        let data = if request.data_json.trim().is_empty() {
            Value::Object(serde_json::Map::new())
        } else {
            serde_json::from_str(&request.data_json).map_err(|error| {
                Status::invalid_argument(format!("Invalid policy data JSON: {error}"))
            })?
        };
        let policy = EmulatorPolicy::new(request.policy_rego).with_data(data);
        self.state
            .lock()
            .await
            .replace_policy(policy)
            .map_err(|error| Status::invalid_argument(format!("Invalid policy: {error}")))?;
        tracing::info!(
            event = "emulator.controller.policy_loaded",
            "Controller loaded OPA/Rego policy"
        );
        Ok(Response::new(controller::LoadPolicyReply {}))
    }

    async fn reset_state(
        &self,
        _request: Request<controller::ResetStateRequest>,
    ) -> Result<Response<controller::ResetStateReply>, Status> {
        tracing::info!(
            event = "emulator.controller.state_reset",
            "Controller reset captured requests"
        );
        self.state.lock().await.reset();
        Ok(Response::new(controller::ResetStateReply {}))
    }

    async fn get_captured_requests(
        &self,
        _request: Request<controller::GetCapturedRequestsRequest>,
    ) -> Result<Response<controller::GetCapturedRequestsReply>, Status> {
        let requests = self
            .state
            .lock()
            .await
            .captured_requests()
            .iter()
            .map(controller::CapturedIpcRequest::try_from)
            .collect::<anyhow::Result<Vec<_>>>()
            .map_err(|error| Status::internal(error.to_string()))?;
        tracing::debug!(count = requests.len(), "Controller queried captured requests");
        Ok(Response::new(controller::GetCapturedRequestsReply { requests }))
    }

    async fn shutdown(
        &self,
        _request: Request<controller::ShutdownRequest>,
    ) -> Result<Response<controller::ShutdownReply>, Status> {
        tracing::info!(
            event = "emulator.controller.shutdown",
            "Controller requested graceful shutdown"
        );
        send_shutdown(&self.shutdown_sender).await;
        Ok(Response::new(controller::ShutdownReply {}))
    }
}

pub(crate) async fn shutdown_signal(shutdown_rx: oneshot::Receiver<()>) {
    let _ = shutdown_rx.await;
}

pub(crate) async fn send_shutdown(shutdown_sender: &Arc<Mutex<Option<oneshot::Sender<()>>>>) {
    let sender = shutdown_sender.lock().await.take();
    if let Some(sender) = sender {
        let _ = sender.send(());
    }
}
