# ==============================================================================
# tripwire: R/safe_callback.R
# GAP 5 — Callback error isolation
# ------------------------------------------------------------------------------
# Every user-supplied callback is wrapped here before being passed to C++.
# This ensures that a throwing callback never propagates into the C++ worker
# thread (which would produce undefined behaviour or a silent crash).
#
# The wrapper:
#   1. Catches any condition (error, warning, message)
#   2. Logs it via .tw_log()
#   3. Issues an R warning on the main thread (non-fatal)
#   4. Increments n_fired only on success
# ==============================================================================

#' @noRd
.tw_safe_callback <- function(id, callback) {
  force(id)
  force(callback)
  
  function(event, path) {
    result <- tryCatch(
      {
        callback(event, path)
        "ok"
      },
      error = function(e) {
        .tw_log(id, paste0("CALLBACK_ERROR:", conditionMessage(e)), path)
        warning(
          "[tripwire] Callback error in watcher '", id, "' ",
          "(event=", event, ", path=", path, "): ",
          conditionMessage(e),
          call. = FALSE
        )
        "error"
      },
      warning = function(w) {
        # Re-issue as a warning so it surfaces, but don't abort
        warning(
          "[tripwire] Callback warning in watcher '", id, "': ",
          conditionMessage(w),
          call. = FALSE
        )
        "warning"
      }
    )
    
    # Increment fired counter on success or warning (not on error)
    if (!is.null(.tw_state$watchers[[id]]) && result != "error") {
      .tw_state$watchers[[id]]$n_fired <-
        .tw_state$watchers[[id]]$n_fired + 1L
    }
    
    invisible(result)
  }
}
