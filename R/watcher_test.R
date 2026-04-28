# ==============================================================================
# tripwire: R/watcher_test.R
# GAP 6 — watcher_test(): dry-run / simulate a filesystem event
# ------------------------------------------------------------------------------
# Essential for two things:
#   1. Unit-testing callback logic without touching the filesystem
#   2. Manual "does my pipeline fire?" verification during development
#
# watcher_test() directly invokes the watcher's current callback (including
# any guards and throttles that have been composed on top of it) with a
# synthetic event and path, exactly as the C++ layer would.
# ==============================================================================


#' Simulate a filesystem event on a watcher (dry-run)
#'
#' Directly invokes the watcher's current callback with a synthetic event
#' and path, bypassing the C++ filesystem layer. All guards and throttles
#' attached to the watcher are evaluated as normal.
#'
#' Use this to:
#' \itemize{
#'   \item Test your callback logic without dropping a real file.
#'   \item Write \pkg{testthat} tests for watcher behaviour.
#'   \item Diagnose why a guard is blocking a callback.
#' }
#'
#' @param id     Character. Watcher ID to test.
#' @param event  Character. Event type to simulate. One of \code{"created"},
#'               \code{"modified"}, \code{"deleted"}, \code{"renamed"}.
#'               Default \code{"created"}.
#' @param path   Character. Synthetic file path passed to the callback.
#'               Defaults to \code{"<watcher_path>/test_event.tmp"}.
#' @param silent Logical. If \code{TRUE}, suppress the informational message
#'               printed before firing. Useful in \pkg{testthat}. Default
#'               \code{FALSE}.
#'
#' @return Invisibly returns the value returned by the callback, or
#'   \code{NULL} if the callback was blocked by a guard.
#'
#' @examples
#' \dontrun{
#' id <- on_arrive("~/nbs_drops/", action = function(event, path) {
#'   message("Pipeline triggered for: ", path)
#' })
#'
#' # Simulate a file arrival without dropping a real file
#' watcher_test(id)
#'
#' # Simulate a specific event + path for guard/throttle debugging
#' watcher_test(id, event = "created", path = "~/nbs_drops/q3_labour.xlsx")
#'
#' # In testthat
#' test_that("callback fires on arrival", {
#'   fired <- FALSE
#'   id <- on_arrive(tmp_dir, action = function(e, p) { fired <<- TRUE })
#'   watcher_test(id, silent = TRUE)
#'   expect_true(fired)
#'   unwatch(id)
#' })
#' }
#'
#' @export
watcher_test <- function(id,
                         event  = "created",
                         path   = NULL,
                         silent = FALSE) {
  
  id    <- as.character(id)
  event <- match.arg(event, c("created", "modified", "deleted", "renamed"))
  
  w <- .tw_state$watchers[[id]]
  if (is.null(w)) {
    stop("No watcher with id '", id, "'. ",
         "Use watcher_list() to see active watchers.", call. = FALSE)
  }
  
  # Schedules have a different signature — reject gracefully
  if (identical(w$type, "schedule")) {
    stop("watcher_test() does not apply to schedule watchers. ",
         "Call the action directly instead.", call. = FALSE)
  }
  
  # Build a sensible default synthetic path
  synth_path <- if (!is.null(path)) {
    as.character(path)
  } else {
    file.path(w$path, "test_event.tmp")
  }
  
  if (!silent) {
    message(
      "[tripwire] watcher_test: firing '", event, "' on '", id, "'\n",
      "           synthetic path: ", synth_path
    )
  }
  
  result <- tryCatch(
    w$callback(event, synth_path),
    error = function(e) {
      message("[tripwire] watcher_test: callback raised an error: ",
              conditionMessage(e))
      NULL
    }
  )
  
  invisible(result)
}


#' Simulate a cron schedule firing immediately
#'
#' For schedule watchers created with \code{\link{on_schedule}}, fires the
#' action immediately regardless of the current time. Equivalent to
#' \code{watcher_test()} for filesystem watchers.
#'
#' @param id Character. Schedule watcher ID.
#'
#' @return Invisibly returns the value returned by the action.
#' @export
#'
#' @examples
#' \dontrun{
#' id <- on_schedule("0 8 * * *", action = ~ message("Morning fetch!"))
#' schedule_test(id)  # fires immediately — no need to wait for 08:00
#' }
schedule_test <- function(id) {
  id <- as.character(id)
  w  <- .tw_state$watchers[[id]]
  
  if (is.null(w)) {
    stop("No watcher/schedule with id '", id, "'.", call. = FALSE)
  }
  if (!identical(w$type, "schedule")) {
    stop("'", id, "' is a filesystem watcher. Use watcher_test() instead.",
         call. = FALSE)
  }
  
  message("[tripwire] schedule_test: firing '", id, "' immediately.")
  
  result <- tryCatch(
    w$callback(),
    error = function(e) {
      message("[tripwire] schedule_test: action raised an error: ",
              conditionMessage(e))
      NULL
    }
  )
  
  invisible(result)
}
