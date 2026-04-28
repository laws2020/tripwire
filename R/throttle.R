# ==============================================================================
# tripwire: R/throttle.R
# GAP 3 — throttle(): fire immediately, suppress for N ms
# ------------------------------------------------------------------------------
# Debounce collapses a burst and fires at the END (trailing edge).
# Throttle fires on the FIRST event then suppresses duplicates for `ms`.
#
# Use-case contrast:
#   debounce — editor writes a file 10 times in 200 ms → fire once at the end
#   throttle — CBN rate file arrives → fire immediately, ignore re-drops for 30s
#
# throttle() wraps an existing watcher's callback in-place, exactly like
# guard() does, so the two can be composed:
#
#   id <- on_arrive("~/cbn_feeds/", action = function(e, p) fetch_rates(p))
#   throttle(id, ms = 30000)
#   guard(id, condition = ~ net_ok(), message = "No network")
# ==============================================================================

#' Throttle a watcher's callback (fire-first, suppress for N ms)
#'
#' Wraps the existing callback so it fires immediately on the first event
#' then suppresses subsequent firings for \code{ms} milliseconds. This is
#' the complement of the built-in debounce (which fires at the trailing edge
#' of a burst).
#'
#' @param id  Character. Watcher ID to throttle.
#' @param ms  Numeric. Suppression window in milliseconds. Default \code{1000}.
#'
#' @return Invisibly \code{TRUE}.
#'
#' @examples
#' \dontrun{
#' id <- on_arrive("~/cbn_feeds/", action = function(event, path) {
#'   fetch_cbn_rates(path)
#' })
#'
#' # Fire immediately on first drop, then ignore re-drops for 30 seconds
#' throttle(id, ms = 30000)
#' }
#'
#' @export
throttle <- function(id, ms = 1000) {
  id <- as.character(id)
  ms <- as.numeric(ms)
  .tw_assert_exists(id)
  
  old_cb   <- .tw_state$watchers[[id]]$callback
  last_env <- new.env(parent = emptyenv())
  last_env$fired <- NULL   # will hold POSIXct of last fire, per path
  
  new_cb <- function(event, path) {
    now      <- proc.time()[["elapsed"]] * 1000  # ms
    last_key <- paste0(event, ":", path)
    last_t   <- last_env$fired[[last_key]]
    
    if (!is.null(last_t) && (now - last_t) < ms) {
      # Still inside the suppression window — silent drop
      .tw_log(id, paste0("THROTTLED:", event), path)
      return(invisible(NULL))
    }
    
    last_env$fired[[last_key]] <- now
    old_cb(event, path)
  }
  
  .tw_state$watchers[[id]]$callback <- new_cb
  .tw_update_callback(id, new_cb)
  
  message("[tripwire] Throttle (", ms, "ms) attached to watcher '", id, "'")
  invisible(TRUE)
}
