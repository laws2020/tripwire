# ==============================================================================
# tripwire: patch note for R/watchers.R
# GAP 5 integration — where to insert .tw_safe_callback() in watch_dir()
# ------------------------------------------------------------------------------
# In watch_dir(), after all input validation and before .tw_start_watcher(),
# wrap the user callback:
#
#   # --- PATCH: isolate callback errors from C++ thread (Gap 5) --------------
#   safe_cb <- .tw_safe_callback(id, callback)
#
# Then pass safe_cb everywhere callback was used:
#
#   .tw_start_watcher(
#     ...
#     callback  = safe_cb,     # <-- was: callback
#     ...
#   )
#
#   .tw_state$watchers[[id]] <- list(
#     ...
#     callback  = safe_cb,     # <-- was: callback
#     ...
#   )
#
# That is the complete change to watchers.R.
# The safe wrapper also increments n_fired, so the manual increment
# that was previously missing from the C++ dispatch path is now handled.
# ==============================================================================

# The patched watch_dir() with Gap 5 integrated:

#' @rdname watch_dir
#' @export
watch_dir <- function(path,
                      pattern   = NULL,
                      events    = c("created", "modified"),
                      callback,
                      recursive = FALSE,
                      debounce  = 500L,
                      id        = NULL) {
  
  path <- normalizePath(path, mustWork = TRUE)
  .tw_check_events(events)
  
  if (!is.function(callback)) {
    stop("`callback` must be a function with arguments (event, path).",
         call. = FALSE)
  }
  if (!is.null(pattern)) {
    tryCatch(
      grepl(pattern, ""),
      error = function(e) stop("Invalid `pattern` regex: ", e$message,
                               call. = FALSE)
    )
  }
  
  id <- if (is.null(id)) .tw_next_id() else as.character(id)
  
  if (id %in% names(.tw_state$watchers)) {
    stop("A watcher with id '", id, "' already exists. ",
         "Use unwatch('", id, "') first.", call. = FALSE)
  }
  
  debounce <- as.integer(debounce)
  
  # GAP 5: wrap in safe callback BEFORE passing to C++ ------------------
  safe_cb <- .tw_safe_callback(id, callback)
  # ---------------------------------------------------------------------
  
  .tw_start_watcher(
    id        = id,
    path      = path,
    recursive = recursive,
    events    = events,
    debounce  = debounce,
    callback  = safe_cb,     # safe wrapper, not raw callback
    pattern   = pattern
  )
  
  .tw_state$watchers[[id]] <- list(
    id        = id,
    type      = "dir",
    path      = path,
    pattern   = pattern,
    events    = events,
    recursive = recursive,
    debounce  = debounce,
    callback  = safe_cb,     # safe wrapper stored so guard()/throttle() compose correctly
    status    = "active",
    created   = Sys.time(),
    n_fired   = 0L
  )
  
  message("[tripwire] Watching directory: ", path,
          if (!is.null(pattern)) paste0(" (pattern: ", pattern, ")"))
  
  invisible(id)
}
