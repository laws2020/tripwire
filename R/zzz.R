# ==============================================================================
# tripwire: R/zzz.R
# Session lifecycle — load hooks and clean shutdown
# ==============================================================================

.onLoad <- function(libname, pkgname) {
  # Nothing to initialise yet — C++ state is static
  invisible(NULL)
}

.onUnload <- function(libpath) {
  # GAP 1: Ensure all C++ watcher threads are stopped when the package
  # is unloaded (session exit, detach, or devtools::reload).
  # Without this, detached std::threads outlive the DLL and cause
  # undefined behaviour / crashes on Windows and segfaults on Linux.
  n <- tryCatch(unwatch_all(), error = function(e) 0L)
  if (n > 0L) message("[tripwire] Cleaned up ", n, " watcher(s) on unload.")
  invisible(NULL)
}

.onDetach <- function(libpath) {
  # Belt-and-suspenders: also fires on library::detach()
  tryCatch(unwatch_all(), error = function(e) invisible(NULL))
  invisible(NULL)
}
