/*
 * Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

use std::{
    fmt,
    task::Poll,
    time::{Duration, Instant},
};

use bytes::Buf;
use http_body::Frame;

use super::state::{now, MetricsState};

/// Measures the reads of a request body, for the request's standard metrics: the time they spend
/// waiting for data, and the number of data bytes they return.
///
/// A wait starts when a read of the body returns [`Poll::Pending`], and ends when a later read
/// returns [`Poll::Ready`]. Waits and bytes are accumulated locally, and added to the request's
/// metrics once: when the body ends, or when the meter is dropped. A wait still in progress then
/// counts until that point.
pub(crate) struct RequestBodyMeter {
    state: MetricsState,
    waiting: Duration,
    pending_since: Option<Instant>,
    bytes: u64,
}

impl RequestBodyMeter {
    pub(crate) fn new(state: MetricsState) -> Self {
        Self {
            state,
            waiting: Duration::ZERO,
            pending_since: None,
            bytes: 0,
        }
    }

    /// Accounts for a read of the body that returned `poll`.
    pub(crate) fn observe<D: Buf, E>(&mut self, poll: &Poll<Option<Result<Frame<D>, E>>>) {
        match poll {
            Poll::Pending => {
                // Only the first of consecutive pending reads starts a wait.
                if self.pending_since.is_none() {
                    self.pending_since = Some(now());
                }
            }
            Poll::Ready(frame) => {
                self.end_wait();
                match frame {
                    Some(Ok(frame)) => {
                        if let Some(data) = frame.data_ref() {
                            self.bytes = self.bytes.saturating_add(data.remaining() as u64);
                        }
                    }
                    Some(Err(_)) => {}
                    None => self.flush(),
                }
            }
        }
    }

    fn end_wait(&mut self) {
        if let Some(since) = self.pending_since.take() {
            self.waiting += now().saturating_duration_since(since);
        }
    }

    /// Adds the waiting time and bytes accumulated so far to the request's metrics.
    fn flush(&mut self) {
        self.end_wait();
        let waiting = std::mem::take(&mut self.waiting);
        let bytes = std::mem::take(&mut self.bytes);
        if !waiting.is_zero() || bytes != 0 {
            self.state.add_request_body_reads(waiting, bytes);
        }
    }
}

impl Drop for RequestBodyMeter {
    fn drop(&mut self) {
        self.flush();
    }
}

impl fmt::Debug for RequestBodyMeter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestBodyMeter")
            .field("waiting", &self.waiting)
            .field("pending_since", &self.pending_since)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}
