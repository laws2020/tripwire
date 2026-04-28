# ==============================================================================
# tripwire: R/log_step_patch.R
# GAP 7 — get_log() fix: retain the .data structured field
# ------------------------------------------------------------------------------
# The original get_log() silently drops the `.data` list that log_step()
# attaches to each entry. For DuckDB / NDJSON use-cases that field is the
# whole point of structured logging.
#
# This file replaces get_log() with a version that:
#   - Returns a `data` list-column (class "list") in the data frame
#   - Stays backward-compatible (columns timestamp, level, message still present)
#   - Adds a `since` parameter (Gap 9 — watcher_log improvement applied here)
# ==============================================================================


#' Retrieve the in-memory session log
#'
#' Returns all log entries written since the session started (or since the
#' last \code{log_config(reset = TRUE)} call) as a tidy data frame.
#'
#' Unlike the original version, the \code{data} column is now included as a
#' \code{list}-column so structured metadata attached via
#' \code{log_step(..., .data = list(...))} is not silently dropped.
#'
#' @param since Optional \code{POSIXct}. If supplied, only entries at or after
#'   this timestamp are returned. Useful for incremental log queries:
#'   \code{get_log(since = Sys.time() - 3600)} returns the last hour.
#' @param level Optional character vector. Filter to one or more log levels.
#'   E.g. \code{c("warn", "error")}.
#'
#' @return A data frame with columns:
#'   \describe{
#'     \item{timestamp}{Character. ISO-8601 timestamp string.}
#'     \item{session}{Character. Session ID set by \code{log_config()}.}
#'     \item{level}{Character. One of \code{"debug"}, \code{"info"},
#'       \code{"warn"}, \code{"error"}.}
#'     \item{message}{Character. Resolved log message.}
#'     \item{data}{List-column. Structured metadata, or \code{NULL} per row.}
#'   }
#'   Returns an empty data frame (with the same columns) if nothing has been
#'   logged yet.
#'
#' @seealso \code{\link{log_config}} to write logs to a file,
#'   \code{\link{log_step}} to emit log entries.
#'
#' @export
#' @examples
#' \dontrun{
#' log_step("step one")
#' log_step("something suspicious", level = "warn")
#' log_step("fetch complete",
#'          .data = list(source = "cbn_api", rows = 1200L))
#'
#' get_log()
#'
#' # Last hour only
#' get_log(since = Sys.time() - 3600)
#'
#' # Errors and warnings only
#' get_log(level = c("warn", "error"))
#'
#' # Read .data metadata from a specific entry
#' df <- get_log()
#' df$data[[3]]  # list(source = "cbn_api", rows = 1200)
#' }
get_log <- function(since = NULL, level = NULL) {
  entries <- .orchrd_log$entries
  
  if (!length(entries)) {
    return(.empty_log_df())
  }
  
  # Filter by timestamp if `since` supplied
  if (!is.null(since)) {
    since <- as.POSIXct(since)
    entries <- Filter(
      function(e) as.POSIXct(e$timestamp) >= since,
      entries
    )
  }
  
  # Filter by level
  if (!is.null(level)) {
    level   <- match.arg(level,
                         c("debug", "info", "warn", "error"),
                         several.ok = TRUE)
    entries <- Filter(function(e) e$level %in% level, entries)
  }
  
  if (!length(entries)) return(.empty_log_df())
  
  df <- data.frame(
    timestamp = vapply(entries, `[[`, "", "timestamp"),
    session   = vapply(entries, `[[`, "", "session"),
    level     = vapply(entries, `[[`, "", "level"),
    message   = vapply(entries, `[[`, "", "message"),
    stringsAsFactors = FALSE
  )
  
  # GAP 7 fix: attach .data as a list-column (not dropped)
  df$data <- lapply(entries, function(e) e$data)
  
  df
}

#' @noRd
.empty_log_df <- function() {
  df      <- data.frame(
    timestamp = character(),
    session   = character(),
    level     = character(),
    message   = character(),
    stringsAsFactors = FALSE
  )
  df$data <- list()
  df
}
