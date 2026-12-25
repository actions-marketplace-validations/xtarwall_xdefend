package xdefend

// XD021C (REVIEW-AUTO-XD021 items 6-7) is SUPERSEDED by XD021D (REVIEW-AUTO-XD021 items 9-11 and the 13:34 dispatcher
// decision): instead of deferring a late WriteHeader until the next Write / Flush and dropping a panicking handler's
// held state before a late page, the block-mode writer is TERMINAL after done and after a panicking handler's done (no
// later WriteHeader / Write / Flush is delivered; one late_write_refused event). Its tests were:
//   - TestCheckWrapLateWriteHeaderThenMarker (item 6) -> TestCheckWrapBlockWriterTerminalAfterDone and
//     TestCheckWrapDoneDeliversDeferredStatus (done itself sends a deferred status, 204 / 304 / Content-Length 0 included)
//   - TestCheckWrapLateWriteAfterPanic (item 7) -> TestCheckWrapAbortRestoresHeadersAndIsTerminal (observe mode still
//     scans, records and forwards late chunks after a panic)
// all in checkwrap_xd021d_test.go.
