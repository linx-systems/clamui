// Entry point of the accessibility harness. It answers the native requests with
// fixed data, then starts the real application. Only built for the axe check;
// the shipped app never loads this file.
import { mockIPC, mockWindows } from "@tauri-apps/api/mocks";

import { mockInvoke } from "./mock-ipc";

mockWindows("main");
mockIPC(mockInvoke, { shouldMockEvents: true });
await import("../src/main");
