//! Metrics collection and instrumentation
//!
//! This module provides Prometheus metrics integration using the `metrics` crate,
//! with instrumentation decoupled from the metrics backend.

use kynos::extract::body::text_as::TextAs;
use kynos::http::media::MediaType;
use kynos::middleware::{Abandonment, Exchange, Observer};
use kynos::prelude::*;
use kynos::router::operation::Route;
use metrics::{counter, describe_counter, describe_gauge, describe_histogram, gauge, histogram};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use tracing::{debug, info};

/// Initialize the Prometheus metrics exporter
///
/// Returns a handle that can be used to render the metrics in Prometheus format
pub fn init_metrics_exporter() -> eyre::Result<PrometheusHandle> {
    let builder = PrometheusBuilder::new();

    // Configure histogram buckets for latency metrics
    let builder = builder
        .set_buckets_for_metric(
            Matcher::Full("http_request_duration_seconds".to_string()),
            &[
                0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
            ],
        )
        .map_err(|e| eyre::eyre!("Failed to set histogram buckets: {}", e))?;

    // Install the exporter
    let handle = builder
        .install_recorder()
        .map_err(|e| eyre::eyre!("Failed to install metrics recorder: {}", e))?;

    // Describe all metrics
    describe_metrics();

    info!("Metrics exporter initialized");
    Ok(handle)
}

/// Describe all metrics for better Prometheus metadata
fn describe_metrics() {
    // HTTP metrics
    describe_counter!(
        "http_requests_total",
        "Total number of HTTP requests received"
    );
    describe_histogram!(
        "http_request_duration_seconds",
        "HTTP request latency in seconds"
    );
    describe_counter!("http_request_errors_total", "Total number of HTTP errors");
    describe_gauge!(
        "http_requests_in_flight",
        "Number of HTTP requests currently being processed"
    );

    // Share-specific metrics
    describe_counter!("share_requests_total", "Total number of requests per share");
    describe_counter!("share_bytes_served_total", "Total bytes served per share");
    describe_counter!("share_errors_total", "Total number of errors per share");

    // File operation metrics
    describe_counter!("file_operations_total", "Total number of file operations");
    describe_histogram!(
        "file_operation_duration_seconds",
        "File operation latency in seconds"
    );

    debug!("Metrics descriptions registered");
}

/// The Prometheus registry the `/metrics` operation renders.
#[derive(Clone)]
pub struct MetricsHandle(pub PrometheusHandle);

impl MetricsHandle {
    /// A handle on a recorder that is not installed: it renders only what is
    /// recorded through it, which is nothing. For tests, which cannot install
    /// the process-wide recorder more than once.
    #[cfg(test)]
    pub fn detached() -> Self {
        Self(PrometheusBuilder::new().build_recorder().handle())
    }
}

/// The Prometheus text exposition format, version 0.0.4.
pub struct PrometheusText;

impl MediaType for PrometheusText {
    const MEDIA_TYPE: &'static str = "text/plain; version=0.0.4";
}

/// Reports the server's metrics in the Prometheus text exposition format.
#[kynos::get("/metrics")]
pub async fn render_metrics(Inject(handle): Inject<MetricsHandle>) -> TextAs<PrometheusText> {
    TextAs::new(handle.0.render())
}

/// Records request counts, latencies, errors and requests in flight.
///
/// An observer, so it changes no response and the API document is unaffected.
/// Each request is labelled with the path template that answered it, never
/// the path that was sent, so a client cannot grow the label set.
pub struct RequestMetrics;

/// The label a request is counted under.
fn route_label(route: Option<Route<'_>>) -> String {
    route.map_or_else(|| "unmatched".to_string(), |r| r.path().to_string())
}

impl<C> Observer<C> for RequestMetrics {
    fn on_request(&self, _request: &kynos::http::Request, _route: Option<Route<'_>>, _context: &C) {
        gauge!("http_requests_in_flight").increment(1.0);
    }

    fn on_response(&self, exchange: &Exchange<'_>, _context: &C) {
        gauge!("http_requests_in_flight").decrement(1.0);

        let method = exchange.method.to_string();
        let path = route_label(exchange.route);
        let status = exchange.response.status();
        let status_code = status.as_u16().to_string();

        counter!(
            "http_requests_total",
            "method" => method.clone(),
            "path" => path.clone(),
            "status" => status_code.clone(),
        )
        .increment(1);

        histogram!(
            "http_request_duration_seconds",
            "method" => method.clone(),
            "path" => path.clone(),
        )
        .record(exchange.elapsed.as_secs_f64());

        if status.is_client_error() || status.is_server_error() {
            counter!(
                "http_request_errors_total",
                "method" => method,
                "path" => path,
                "status" => status_code,
            )
            .increment(1);
        }
    }

    fn on_abandoned(&self, _abandonment: &Abandonment<'_>, _context: &C) {
        gauge!("http_requests_in_flight").decrement(1.0);
    }
}

/// Record a share-specific metric
///
/// `share_name` becomes a label, so it must be a configured share's name,
/// never one taken unchecked from a request.
pub fn record_share_request(share_name: &str, bytes_served: u64, success: bool) {
    counter!(
        "share_requests_total",
        "share" => share_name.to_string(),
        "success" => success.to_string(),
    )
    .increment(1);

    if success {
        counter!(
            "share_bytes_served_total",
            "share" => share_name.to_string(),
        )
        .increment(bytes_served);
    } else {
        counter!(
            "share_errors_total",
            "share" => share_name.to_string(),
        )
        .increment(1);
    }
}

/// Record a file operation metric
pub fn record_file_operation(operation: &str, duration: std::time::Duration) {
    counter!(
        "file_operations_total",
        "operation" => operation.to_string(),
    )
    .increment(1);

    histogram!(
        "file_operation_duration_seconds",
        "operation" => operation.to_string(),
    )
    .record(duration.as_secs_f64());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_record_file_operation_does_not_panic() {
        record_file_operation("read_metadata", Duration::from_millis(5));
        record_file_operation("open", Duration::from_millis(1));
        record_file_operation("read_directory", Duration::from_micros(200));
    }

    #[test]
    fn test_record_share_request_does_not_panic() {
        record_share_request("test_share", 1024, true);
        record_share_request("test_share", 0, false);
        record_share_request("other_share", 512, true);
    }
}
