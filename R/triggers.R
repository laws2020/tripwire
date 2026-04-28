# ==============================================================================
# tripwire: R/triggers.R
# High-level trigger API: fire_on() and the on_*() shorthands
# ------------------------------------------------------------------------------
# These functions are the primary interface most users will touch.
# They wrap watch_dir/watch_file in opinionated, readable verbs.
# ==============================================================================


# ==============================================================================
# fire_on()  — the general-purpose trigger binder
# ==============================================================================
#
#' Bind an action to a filesystem event
#'
#' The main trigger API. Declaratively describes: "when THIS event happens
#' to files matching THIS pattern in THIS location, run THIS action."
#'
#' @param event      Character. One of \code{"arrive"}, \code{"change"},
#'                   \code{"leave"}, \code{"rename"} — or the raw inotify
#'                   equivalents \code{"created"}, \code{"modified"},
#'                   \code{"deleted"}, \code{"renamed"}.
#' @param path       Character. Directory (or file) to watch.
#' @param action     A function accepting \code{(event, path)}, OR a
#'                   one-sided formula \code{~ expr} where \code{.path} and
#'                   \code{.event} are available as named bindings. See
#'                   examples.
#' @param pattern    Optional regex for matching filenames. \code{NULL} matches
#'                   everything.
#' @param recursive  Watch subdirectories? Default \code{FALSE}.
#' @param debounce   Milliseconds debounce window. Default \code{500L}.
#' @param id         Optional watcher ID.
#'
#' @return Invisibly returns the watcher ID.
#'
#' @examples
#' \dontrun{
#' # Formula syntax — quick one-liners
#' fire_on("arrive", "~/nbs_drops/", pattern = "\\.xlsx$",
#'         action = ~ message("File arrived: ", .path))
#'
#' # Function syntax — full pipeline trigger
#' fire_on("arrive", "~/cbn_feeds/",
#'         action = function(event, path) {
#'           opennaijR::fetch("NGA", "inflation")
#'         })
#'
#' # Trigger orchrd pipeline on config change
#' fire_on("change", "~/configs/pipeline.yml",
#'         action = ~ orchrd::reload_config(.path))
#' }
#'
#' @export
fire_on <- function(event,
                    path,
                    action,
                    pattern   = NULL,
                    recursive = FALSE,
                    debounce  = 500L,
                    id        = NULL) {

  # Normalise friendly event aliases to canonical names
  event <- .tw_normalise_event(event)

  # Accept formula shorthand: ~ expr  →  function(event, path) { expr }
  # Inside the formula, .event and .path are bound
  callback <- .tw_as_callback(action)

  # Decide whether path is a file or a directory
  path_norm <- suppressWarnings(normalizePath(path, mustWork = FALSE))

  if (file.exists(path_norm) && !dir.exists(path_norm)) {
    # It's an existing file — use watch_file
    watch_file(
      path     = path_norm,
      events   = event,
      callback = callback,
      debounce = debounce,
      id       = id
    )
  } else {
    # Directory (or not-yet-existing path treated as directory)
    watch_dir(
      path      = path_norm,
      pattern   = pattern,
      events    = event,
      callback  = callback,
      recursive = recursive,
      debounce  = debounce,
      id        = id
    )
  }
}


# ==============================================================================
# Shorthand aliases
# ==============================================================================

#' Trigger action when a file arrives (is created)
#'
#' Shorthand for \code{fire_on("arrive", ...)}.
#'
#' @inheritParams fire_on
#' @export
#'
#' @examples
#' \dontrun{
#' on_arrive("~/nbs_drops/", pattern = "\\.xlsx$",
#'           action = ~ opennaijR::fetch("NGA", "labour_force", file = .path))
#' }
on_arrive <- function(path, action, pattern = NULL,
                      recursive = FALSE, debounce = 500L, id = NULL) {
  fire_on("arrive", path = path, action = action, pattern = pattern,
          recursive = recursive, debounce = debounce, id = id)
}


#' Trigger action when a file is modified
#'
#' Shorthand for \code{fire_on("change", ...)}.
#'
#' @inheritParams fire_on
#' @export
#'
#' @examples
#' \dontrun{
#' on_change("~/configs/settings.yml",
#'           action = ~ message("Config updated — reload needed"))
#' }
on_change <- function(path, action, pattern = NULL,
                      recursive = FALSE, debounce = 500L, id = NULL) {
  fire_on("change", path = path, action = action, pattern = pattern,
          recursive = recursive, debounce = debounce, id = id)
}


#' Trigger action when a file is deleted
#'
#' Shorthand for \code{fire_on("leave", ...)}.
#'
#' @inheritParams fire_on
#' @export
on_leave <- function(path, action, pattern = NULL,
                     recursive = FALSE, debounce = 500L, id = NULL) {
  fire_on("leave", path = path, action = action, pattern = pattern,
          recursive = recursive, debounce = debounce, id = id)
}


#' Trigger action when a file is renamed
#'
#' Shorthand for \code{fire_on("rename", ...)}.
#'
#' @inheritParams fire_on
#' @export
on_rename <- function(path, action, pattern = NULL,
                      recursive = FALSE, debounce = 500L, id = NULL) {
  fire_on("rename", path = path, action = action, pattern = pattern,
          recursive = recursive, debounce = debounce, id = id)
}


# ==============================================================================
# Internal helpers
# ==============================================================================

# Map friendly aliases → canonical event names used by the C++ layer
.tw_normalise_event <- function(event) {
  aliases <- c(
    arrive   = "created",
    change   = "modified",
    leave    = "deleted",
    rename   = "renamed",
    # pass-through (already canonical)
    created  = "created",
    modified = "modified",
    deleted  = "deleted",
    renamed  = "renamed"
  )
  out <- aliases[tolower(trimws(event))]
  bad <- is.na(out)
  if (any(bad)) {
    stop("Unknown event alias(es): ",
         paste(event[bad], collapse = ", "), "\n",
         "  Use: arrive, change, leave, rename  ",
         "(or: created, modified, deleted, renamed)",
         call. = FALSE)
  }
  unname(out)
}

# Convert a formula or function into a proper callback(event, path)
.tw_as_callback <- function(action) {
  if (is.function(action)) {
    # Validate that it accepts at least two args (or uses ...)
    params <- formals(action)
    if (length(params) < 2 && !"..." %in% names(params)) {
      stop(
        "`action` function must accept (event, path) — got only ",
        length(params), " argument(s).",
        call. = FALSE
      )
    }
    return(action)
  }

  if (inherits(action, "formula")) {
    # one-sided formula: ~ expr
    if (length(action) != 2L) {
      stop("`action` formula must be one-sided, e.g. ~ message(.path)",
           call. = FALSE)
    }
    expr <- action[[2L]]
    env  <- environment(action)

    # Return a function where .event and .path are bound
    return(function(event, path) {
      env$.event <- event
      env$.path  <- path
      eval(expr, envir = env)
    })
  }

  stop("`action` must be a function or a one-sided formula (~).", call. = FALSE)
}
