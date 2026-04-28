# ==============================================================================
# tripwire: R/management_patch.R
# GAP 9 — watcher_log() with `since` parameter
# ------------------------------------------------------------------------------
# The original watcher_log() is tail-only (last N entries). For audit /
# compliance pipelines — exactly the TSBoS and NBS use-case — you need to
# query by time window, not by tail count.
#
# This replaces watcher_log() with a version that supports both modes.
# ==============================================================================


#' Show the event log for a watcher (or all watchers)
#'
#' Returns logged filesystem events as a data frame. Supports both tail-based
#' and time-based filtering so the log is useful interactively and in audit
#' pipelines.
#'
#' @param id    Character watcher ID, or \code{NULL} for all watchers.
#' @param n     Maximum number of log entries to return. Ignored when
#'              \code{since} is supplied. Default \code{20L}.
#' @param since Optional \code{POSIXct} (or anything coercible via
#'              \code{as.POSIXct}). When supplied, returns \emph{all} entries
#'              at or after this timestamp, ignoring \code{n}.
#'              Example: \code{Sys.time() - 3600} for the last hour.
#' @param level Optional character vector. Filter to specific event prefixes,
#'              e.g. \code{"GUARDED"}, \code{"THROTTLED"},
#'              \code{"CALLBACK_ERROR"}, or \code{"FIRED"}.
#'
#' @return A \code{data.frame} with columns \code{id}, \code{event},
#'   \code{path}, \code{timestamp}.
#'
#' @export
#' @examples
#' \dontrun{
#' # Last 20 events across all watchers (default)
#' watcher_log()
#'
#' # All events for a specific watcher in the last hour
#' watcher_log("tw_1", since = Sys.time() - 3600)
#'
#' # All GUARDED (blocked) events today
#' watcher_log(since = as.POSIXct(Sys.Date()), level = "GUARDED")
#'
#' # Last 50 events regardless of age
#' watcher_log(n = 50)
#' }
watcher_log <- function(id = NULL, n = 20L, since = NULL, level = NULL) {
  log <- .tw_state$log
  
  if (!length(log)) {
    message("[tripwire] No events logged yet.")
    return(invisible(.empty_watcher_log_df()))
  }
  
  # Filter by watcher ID
  if (!is.null(id)) {
    log <- Filter(function(e) e$id == id, log)
  }
  
  # Filter by event prefix (GUARDED, THROTTLED, CALLBACK_ERROR, FIRED, etc.)
  if (!is.null(level)) {
    level <- toupper(level)
    log   <- Filter(
      function(e) any(startsWith(toupper(e$event), level)),
      log
    )
  }
  
  # GAP 9: time-based filter takes priority over tail n
  if (!is.null(since)) {
    cutoff <- as.POSIXct(since)
    log    <- Filter(function(e) e$timestamp >= cutoff, log)
  } else {
    # Original tail-n behaviour
    n   <- min(as.integer(n), length(log))
    log <- log[(length(log) - n + 1L):length(log)]
  }
  
  if (!length(log)) {
    message("[tripwire] No matching log entries.")
    return(invisible(.empty_watcher_log_df()))
  }
  
  rows <- lapply(log, function(e) {
    data.frame(
      id        = e$id,
      event     = e$event,
      path      = e$path,
      timestamp = e$timestamp,
      stringsAsFactors = FALSE
    )
  })
  
  out          <- do.call(rbind, rows)
  rownames(out) <- NULL
  out
}

#' @noRd
.empty_watcher_log_df <- function() {
  data.frame(
    id        = character(),
    event     = character(),
    path      = character(),
    timestamp = as.POSIXct(character()),
    stringsAsFactors = FALSE
  )
}
