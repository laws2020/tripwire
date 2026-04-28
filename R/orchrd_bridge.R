# ==============================================================================
# tripwire: R/orchrd_bridge.R
# Integration helpers for the orchrd Control Room package
# ------------------------------------------------------------------------------
# These functions are the seam between tripwire (alarm system) and orchrd
# (control room). tripwire detects that something happened; orchrd decides
# what the system does about it.
#
# orchrd is a soft dependency: tripwire works without it, but these helpers
# check for its presence and give a clear error if it's missing.
# ==============================================================================

.tw_require_orchrd <- function() {
  if (!requireNamespace("orchrd", quietly = TRUE)) {
    stop(
      "The `orchrd` package is required for this function.\n",
      "  Install it with: remotes::install_github('your-org/orchrd')",
      call. = FALSE
    )
  }
}


# ==============================================================================
# pipe_on_arrive()  — the primary orchrd integration point
# ==============================================================================
#
#' Fire an orchrd pipeline when a file arrives
#'
#' Combines \code{\link{on_arrive}} with \code{orchrd::run_bg()} so that a
#' complete orchrd pipeline is dispatched in the background the moment a
#' matching file lands in \code{path}.
#'
#' The file path is injected into the pipeline call as the named argument
#' \code{.file}, so your pipeline can optionally consume it.
#'
#' @param path      Directory to watch.
#' @param pipeline  A function (or \code{orchrd} pipeline object) to run.
#' @param pattern   Optional filename regex.
#' @param recursive Watch subdirectories? Default \code{FALSE}.
#' @param debounce  Milliseconds debounce. Default \code{500L}.
#' @param guard_fns Optional named list of zero-argument guard functions.
#'                  All must return \code{TRUE} for the pipeline to fire.
#'                  Example: \code{list(disk = disk_ok, net = net_ok)}.
#' @param id        Optional watcher ID.
#' @param ...       Additional arguments forwarded to \code{orchrd::run_bg()}.
#'
#' @return Invisibly returns the watcher ID.
#'
#' @examples
#' \dontrun{
#' # Fire the NBS labour force pipeline whenever a new XLSX drops
#' pipe_on_arrive(
#'   "~/nbs_drops/",
#'   pattern  = "\\.xlsx$",
#'   pipeline = function(.file) {
#'     opennaijR::fetch("NGA", "labour_force", file = .file)
#'   },
#'   guard_fns = list(disk = disk_ok, net = net_ok)
#' )
#' }
#'
#' @export
pipe_on_arrive <- function(path,
                           pipeline,
                           pattern   = NULL,
                           recursive = FALSE,
                           debounce  = 500L,
                           guard_fns = list(),
                           id        = NULL,
                           ...) {
  .tw_require_orchrd()

  dots <- list(...)

  callback <- function(event, file_path) {
    # Evaluate guards
    for (nm in names(guard_fns)) {
      ok <- tryCatch(isTRUE(guard_fns[[nm]]()), error = function(e) FALSE)
      if (!ok) {
        warning(
          "[tripwire] pipe_on_arrive: guard '", nm,
          "' failed — pipeline not dispatched for: ", file_path,
          call. = FALSE
        )
        return(invisible(NULL))
      }
    }

    # Dispatch via orchrd::run_bg()
    message("[tripwire] Dispatching orchrd pipeline for: ", file_path)
    args <- c(list(pipeline, .file = file_path), dots)
    do.call(orchrd::run_bg, args)
  }

  on_arrive(
    path      = path,
    action    = callback,
    pattern   = pattern,
    recursive = recursive,
    debounce  = debounce,
    id        = id
  )
}


# ==============================================================================
# pipe_on_change()
# ==============================================================================
#
#' Re-run an orchrd pipeline when a config or data file changes
#'
#' Useful for live-reloading a pipeline when its configuration file is edited.
#'
#' @inheritParams pipe_on_arrive
#'
#' @examples
#' \dontrun{
#' pipe_on_change(
#'   "~/configs/pipeline.yml",
#'   pipeline = function(.file) orchrd::reload_config(.file)
#' )
#' }
#'
#' @export
pipe_on_change <- function(path,
                           pipeline,
                           pattern   = NULL,
                           recursive = FALSE,
                           debounce  = 1000L,
                           guard_fns = list(),
                           id        = NULL,
                           ...) {
  .tw_require_orchrd()

  dots <- list(...)

  callback <- function(event, file_path) {
    for (nm in names(guard_fns)) {
      ok <- tryCatch(isTRUE(guard_fns[[nm]]()), error = function(e) FALSE)
      if (!ok) {
        warning("[tripwire] pipe_on_change: guard '", nm,
                "' failed — reload skipped.", call. = FALSE)
        return(invisible(NULL))
      }
    }

    message("[tripwire] Config changed — dispatching reload pipeline.")
    args <- c(list(pipeline, .file = file_path), dots)
    do.call(orchrd::run_bg, args)
  }

  on_change(
    path      = path,
    action    = callback,
    pattern   = pattern,
    recursive = recursive,
    debounce  = debounce,
    id        = id
  )
}


# ==============================================================================
# tw_health_report()
# ==============================================================================
#
#' Run all built-in health checks and return a summary
#'
#' A quick system snapshot that can be embedded in an orchrd health_check()
#' pipeline or printed interactively.
#'
#' @param path   Path for disk check. Default \code{"."}.
#' @param host   Host for network ping. Default \code{"8.8.8.8"}.
#' @param min_mb Minimum free RAM in MB. Default \code{500}.
#'
#' @return A named logical vector: \code{disk}, \code{memory}, \code{network}.
#'   Prints a formatted summary as a side effect.
#'
#' @export
tw_health_report <- function(path = ".", host = "8.8.8.8", min_mb = 500) {
  checks <- c(
    disk    = disk_ok(path  = path),
    memory  = mem_ok(min_mb = min_mb),
    network = net_ok(host   = host)
  )

  symbols <- ifelse(checks, "\u2713", "\u2717")  # ✓ / ✗
  labels  <- c(
    disk    = sprintf("Disk       %s  (threshold: %.0f%%)", symbols["disk"],    90),
    memory  = sprintf("Memory     %s  (min free: %d MB)",  symbols["memory"],  min_mb),
    network = sprintf("Network    %s  (host: %s)",          symbols["network"], host)
  )

  cat("[tripwire] System Health\n",
      paste0("  ", labels, collapse = "\n"),
      "\n", sep = "")

  invisible(checks)
}
''
