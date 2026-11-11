// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The room of the record buffers the session tests answer into.

use busbar_plugin_sdk::records::{Fixed, Reply};

use super::Room;

impl Room for Reply {
    fn holds(&mut self, _need: usize) -> bool {
        true
    }
}

impl Room for Fixed<'_> {
    fn holds(&mut self, need: usize) -> bool {
        self.capacity() - self.len() >= need
    }
}
