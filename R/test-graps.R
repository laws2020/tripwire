# ==============================================================================
# tripwire: tests/testthat/test-gaps.R
# Test coverage for all 9 gaps
# ==============================================================================

# ── helpers ───────────────────────────────────────────────────────────────────

tmp_dir <- function() {
  d <- tempfile("tw_test_")
  dir.create(d)
  d
}

# ── GAP 1: .onUnload cleanup ──────────────────────────────────────────────────

test_that("GAP 1: unwatch_all() is safe to call with no watchers", {
  # Simulates what .onUnload does
  expect_silent(unwatch_all())
})

# ── GAP 3: throttle() ────────────────────────────────────────────────────────

test_that("GAP 3: throttle() suppresses subsequent firings within window", {
  d    <- tmp_dir()
  hits <- integer(0)
  
  id <- on_arrive(d, action = function(e, p) {
    hits <<- c(hits, as.integer(proc.time()[["elapsed"]] * 1000))
  })
  
  # Apply a 500ms throttle
  throttle(id, ms = 500)
  
  # Simulate two rapid events via watcher_test
  watcher_test(id, silent = TRUE)
  watcher_test(id, silent = TRUE)   # should be suppressed
  
  expect_equal(length(hits), 1L,
               info = "Second firing should be suppressed by throttle")
  
  unwatch(id)
})

test_that("GAP 3: throttle() allows firing after the window expires", {
  d    <- tmp_dir()
  hits <- 0L
  
  id <- on_arrive(d, action = function(e, p) hits <<- hits + 1L)
  throttle(id, ms = 1)  # 1ms window — essentially expired immediately
  
  watcher_test(id, silent = TRUE)
  Sys.sleep(0.01)
  watcher_test(id, silent = TRUE)
  
  expect_equal(hits, 2L)
  unwatch(id)
})

# ── GAP 4: on_schedule() ─────────────────────────────────────────────────────

test_that("GAP 4: on_schedule() registers a schedule watcher", {
  skip_if_not_installed("later")
  
  id <- on_schedule("* * * * *", action = ~ invisible(NULL))
  expect_true(id %in% names(.tw_state$watchers))
  expect_equal(.tw_state$watchers[[id]]$type, "schedule")
  unwatch(id)
})

test_that("GAP 4: on_schedule() rejects invalid cron expression", {
  skip_if_not_installed("later")
  expect_error(on_schedule("* * * *", action = ~ NULL),   # 4 fields
               "5 fields")
  expect_error(on_schedule("60 * * * *", action = ~ NULL), # min out of range
               "out of range")
})

test_that("GAP 4: schedule_test() fires action immediately", {
  skip_if_not_installed("later")
  
  fired <- FALSE
  id <- on_schedule("0 3 * * *",   # 03:00 — won't naturally fire in tests
                    action = function() { fired <<- TRUE })
  schedule_test(id)
  expect_true(fired)
  unwatch(id)
})

# ── GAP 5: callback error isolation ──────────────────────────────────────────

test_that("GAP 5: throwing callback issues warning, not crash", {
  d  <- tmp_dir()
  id <- on_arrive(d, action = function(e, p) stop("boom"))
  
  expect_warning(
    watcher_test(id, silent = TRUE),
    "boom"
  )
  
  # Watcher should still be alive after the throwing callback
  expect_true(id %in% names(.tw_state$watchers))
  unwatch(id)
})

test_that("GAP 5: n_fired not incremented on callback error", {
  d  <- tmp_dir()
  id <- on_arrive(d, action = function(e, p) stop("boom"))
  
  suppressWarnings(watcher_test(id, silent = TRUE))
  
  expect_equal(.tw_state$watchers[[id]]$n_fired, 0L)
  unwatch(id)
})

test_that("GAP 5: n_fired incremented on successful callback", {
  d     <- tmp_dir()
  id    <- on_arrive(d, action = function(e, p) invisible(NULL))
  
  watcher_test(id, silent = TRUE)
  watcher_test(id, silent = TRUE)
  
  expect_equal(.tw_state$watchers[[id]]$n_fired, 2L)
  unwatch(id)
})

# ── GAP 6: watcher_test() ────────────────────────────────────────────────────

test_that("GAP 6: watcher_test() fires callback with correct args", {
  d       <- tmp_dir()
  got_evt <- NULL
  got_pth <- NULL
  
  id <- on_arrive(d, action = function(e, p) {
    got_evt <<- e
    got_pth <<- p
  })
  
  watcher_test(id, event = "modified", path = "/fake/file.csv", silent = TRUE)
  
  expect_equal(got_evt, "modified")
  expect_equal(got_pth, "/fake/file.csv")
  unwatch(id)
})

test_that("GAP 6: watcher_test() errors on unknown id", {
  expect_error(watcher_test("nonexistent_id"), "No watcher")
})

test_that("GAP 6: watcher_test() rejects schedule watcher", {
  skip_if_not_installed("later")
  id <- on_schedule("* * * * *", action = ~ NULL)
  expect_error(watcher_test(id), "schedule watchers")
  unwatch(id)
})

# ── GAP 7: get_log() retains .data list-column ───────────────────────────────

test_that("GAP 7: get_log() returns data list-column", {
  log_config(reset = TRUE)
  log_step("test entry", .data = list(source = "cbn", rows = 42L))
  
  df <- get_log()
  expect_true("data" %in% names(df))
  expect_type(df$data, "list")
  expect_equal(df$data[[1]]$rows, 42L)
})

test_that("GAP 7: get_log(since=) filters by timestamp", {
  log_config(reset = TRUE)
  log_step("before")
  cutoff <- Sys.time()
  Sys.sleep(0.01)
  log_step("after")
  
  df <- get_log(since = cutoff)
  expect_equal(nrow(df), 1L)
  expect_equal(df$message, "after")
})

test_that("GAP 7: get_log(level=) filters by level", {
  log_config(reset = TRUE)
  log_step("info msg",  level = "info")
  log_step("warn msg",  level = "warn")
  log_step("error msg", level = "error")
  
  df <- get_log(level = c("warn", "error"))
  expect_equal(nrow(df), 2L)
  expect_true(all(df$level %in% c("warn", "error")))
})

# ── GAP 8: DESCRIPTION — tested via installed package metadata ────────────────

test_that("GAP 8: package does not list orchrd or openafrR as a dependency", {
  desc <- packageDescription("tripwire")
  deps <- paste(desc$Imports, desc$Suggests, desc$Depends, sep = "\n")
  expect_false(grepl("orchrd",   deps, ignore.case = TRUE))
  expect_false(grepl("openafrR", deps, ignore.case = TRUE))
})

# ── GAP 9: watcher_log(since=) ───────────────────────────────────────────────

test_that("GAP 9: watcher_log(since=) filters by time", {
  # Manually seed the log
  d  <- tmp_dir()
  id <- on_arrive(d, action = function(e, p) invisible(NULL))
  
  # Inject old entry
  old_entry <- list(id = id, event = "created", path = "/old",
                    timestamp = Sys.time() - 7200)
  .tw_state$log <- c(.tw_state$log, list(old_entry))
  
  # Inject recent entry
  new_entry <- list(id = id, event = "created", path = "/new",
                    timestamp = Sys.time())
  .tw_state$log <- c(.tw_state$log, list(new_entry))
  
  df <- watcher_log(id, since = Sys.time() - 3600)
  
  expect_true(all(df$path != "/old"))
  expect_true(any(df$path == "/new"))
  
  unwatch(id)
})

test_that("GAP 9: watcher_log() default tail behaviour unchanged", {
  # Inject 25 entries
  for (i in seq_len(25)) {
    .tw_state$log <- c(.tw_state$log, list(
      list(id = "tw_test", event = "created",
           path = paste0("/f", i), timestamp = Sys.time())
    ))
  }
  
  df <- watcher_log(n = 5)
  expect_equal(nrow(df), 5L)
})
