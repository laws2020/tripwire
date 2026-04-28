# ==============================================================================
# tripwire: R/guards.R
# Conditional safeguards that can block a callback from firing
# ------------------------------------------------------------------------------
# guard() lets you attach a condition to any watcher so that the callback
# only fires when the system is healthy enough to handle it.
# This is the lightweight bridge to hardware/system health monitoring —
# implemented in pure R/shell for now, upgradeable to C++ sensors later.
# ==============================================================================


# ==============================================================================
# guard()
# ==============================================================================
#
#' Attach a safety condition to a watcher
#'
#' Wraps the watcher's existing callback so it only fires when
#' \code{condition()} returns \code{TRUE}. If the condition fails, the event
#' is logged and the \code{on_fail} action is taken instead.
#'
#' Multiple guards can be attached to the same watcher — they are evaluated
#' in the order they were added, and \emph{all} must pass for the callback to
#' fire.
#'
#' @param id        Character. Watcher ID to protect.
#' @param condition A zero-argument function that returns \code{TRUE} (safe to
#'                  fire) or \code{FALSE} (hold back).
#' @param message   Character. Human-readable reason shown when the guard
#'                  blocks the callback.
#' @param on_fail   One of \code{"warn"} (default), \code{"stop"}, or
#'                  \code{"silent"}. What to do when the guard blocks.
#'
#' @return Invisibly \code{TRUE}.
#'
#' @examples
#' \dontrun{
#' id <- on_arrive("~/cbn_feeds/", action = function(event, path) {
#'   opennaijR::fetch("NGA", "inflation")
#' })
#'
#' # Only fetch if disk is not critically full
#' guard(id,
#'       condition = ~ disk_ok(threshold = 0.90),
#'       message   = "Disk > 90% full — skipping fetch")
#'
#' # Only fetch if available memory > 500 MB
#' guard(id,
#'       condition = ~ mem_ok(min_mb = 500),
#'       message   = "Low memory — pipeline paused")
#' }
#'
#' @export
guard <- function(id, condition, message = "Guard condition failed",
                  on_fail = c("warn", "stop", "silent")) {

  id      <- as.character(id)
  on_fail <- match.arg(on_fail)
  .tw_assert_exists(id)

  # Accept formula: ~ expr
  cond_fn <- if (inherits(condition, "formula")) {
    env  <- environment(condition)
    expr <- condition[[2L]]
    function() eval(expr, envir = env)
  } else if (is.function(condition)) {
    condition
  } else {
    stop("`condition` must be a zero-argument function or a formula.",
         call. = FALSE)
  }

  # Wrap the existing callback
  old_cb <- .tw_state$watchers[[id]]$callback
  msg    <- message  # capture before namespace collision

  new_cb <- function(event, path) {
    ok <- tryCatch(
      isTRUE(cond_fn()),
      error = function(e) {
        warning("[tripwire] guard condition error: ", e$message, call. = FALSE)
        FALSE
      }
    )

    if (ok) {
      old_cb(event, path)
    } else {
      .tw_log(id, paste0("GUARDED:", event), path)
      switch(on_fail,
             warn   = warning("[tripwire] Guard blocked event (", event, "): ",
                              msg, call. = FALSE),
             stop   = stop("[tripwire] Guard blocked event (", event, "): ",
                           msg, call. = FALSE),
             silent = invisible(NULL)
      )
    }
  }

  .tw_state$watchers[[id]]$callback <- new_cb
  # Update the live C++ callback reference
  .tw_update_callback(id, new_cb)

  message("[tripwire] Guard attached to watcher '", id, "'")
  invisible(TRUE)
}


# ==============================================================================
# Built-in condition helpers  (pure R — no C++ required yet)
# ==============================================================================

#' Check available disk space
#'
#' Returns \code{TRUE} if disk usage on the partition containing \code{path}
#' is at or below \code{threshold}.
#'
#' @param path      Character. Path on the partition to check. Default
#'                  \code{"."} (current working directory).
#' @param threshold Numeric in \eqn{[0, 1]}. Maximum acceptable usage
#'                  fraction. Default \code{0.90} (90 \%).
#'
#' @return Logical scalar.
#'
#' @examples
#' disk_ok()          # TRUE if < 90 % used on current partition
#' disk_ok(threshold = 0.95)
#'
#' @export
disk_ok <- function(path = ".", threshold = 0.90) {
  info <- tryCatch(
    {
      # Use system df for cross-platform reliability
      if (.Platform$OS.type == "windows") {
        # PowerShell: get disk free
        cmd <- sprintf(
          "powershell -Command \"(Get-PSDrive -Name (Split-Path -Qualifier '%s').TrimEnd(':')).Used / ((Get-PSDrive -Name (Split-Path -Qualifier '%s').TrimEnd(':')).Used + (Get-PSDrive -Name (Split-Path -Qualifier '%s').TrimEnd(':')).Free)\"",
          path, path, path
        )
        as.numeric(trimws(system(cmd, intern = TRUE)))
      } else {
        # POSIX df -k
        lines <- system(
          paste("df -k", shQuote(normalizePath(path, mustWork = FALSE))),
          intern = TRUE
        )
        parts  <- strsplit(trimws(lines[length(lines)]), "\\s+")[[1L]]
        used   <- as.numeric(parts[3L])
        avail  <- as.numeric(parts[4L])
        used / (used + avail)
      }
    },
    error = function(e) {
      warning("[tripwire] disk_ok() could not read disk stats: ", e$message,
              call. = FALSE)
      NA_real_
    }
  )

  if (is.na(info)) return(TRUE)  # fail open — don't block if we can't check
  isTRUE(info <= threshold)
}


#' Check available system memory
#'
#' Returns \code{TRUE} if free/available memory is at least \code{min_mb}
#' megabytes.
#'
#' @param min_mb Numeric. Minimum megabytes of free memory required.
#'               Default \code{500}.
#'
#' @return Logical scalar.
#'
#' @export
mem_ok <- function(min_mb = 500) {
  free_mb <- tryCatch(
    {
      if (.Platform$OS.type == "windows") {
        cmd <- "powershell -Command \"(Get-CimInstance Win32_OperatingSystem).FreePhysicalMemory / 1024\""
        as.numeric(trimws(system(cmd, intern = TRUE)))
      } else if (file.exists("/proc/meminfo")) {
        lines  <- readLines("/proc/meminfo", warn = FALSE)
        avail  <- grep("^MemAvailable:", lines, value = TRUE)
        if (length(avail)) {
          as.numeric(gsub("[^0-9]", "", avail)) / 1024  # kB → MB
        } else {
          NA_real_
        }
      } else {
        # macOS: vm_stat
        raw  <- system("vm_stat", intern = TRUE)
        free <- grep("Pages free", raw, value = TRUE)
        spec <- grep("Pages speculative", raw, value = TRUE)
        page_size <- 4096  # bytes (standard on macOS)
        pages_free <- as.numeric(gsub("[^0-9]", "", free))
        pages_spec  <- as.numeric(gsub("[^0-9]", "", spec))
        ((pages_free + pages_spec) * page_size) / 1024^2
      }
    },
    error = function(e) {
      warning("[tripwire] mem_ok() could not read memory stats: ", e$message,
              call. = FALSE)
      NA_real_
    }
  )

  if (is.na(free_mb)) return(TRUE)  # fail open
  isTRUE(free_mb >= min_mb)
}


#' Check network reachability
#'
#' Pings \code{host} and returns \code{TRUE} if it responds within
#' \code{timeout} seconds.
#'
#' @param host    Character. Hostname or IP to ping. Default
#'                \code{"8.8.8.8"} (Google DNS — quick, reliable).
#' @param timeout Numeric. Seconds to wait. Default \code{3}.
#'
#' @return Logical scalar.
#'
#' @export
net_ok <- function(host = "8.8.8.8", timeout = 3) {
  tryCatch(
    {
      if (.Platform$OS.type == "windows") {
        cmd <- sprintf("ping -n 1 -w %d %s", as.integer(timeout * 1000), host)
      } else {
        cmd <- sprintf("ping -c 1 -W %d %s", as.integer(timeout), host)
      }
      ret <- system(cmd, ignore.stdout = TRUE, ignore.stderr = TRUE)
      ret == 0L
    },
    error = function(e) {
      warning("[tripwire] net_ok() ping failed: ", e$message, call. = FALSE)
      TRUE  # fail open
    }
  )
}
