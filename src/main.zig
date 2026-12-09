const std = @import("std");
const builtin = @import("builtin");

const watcher_dir = ".watcher";
const index_path = ".watcher/.index";

const Digest = [std.crypto.hash.sha2.Sha256.digest_length]u8;

const DigestContext = struct {
    pub inline fn hash(_: @This(), k: Digest) u64 {
        return std.mem.readInt(u64, k[0..8], .little);
    }
    pub inline fn eql(_: @This(), a: Digest, b: Digest) bool {
        return std.mem.eql(u8, &a, &b);
    }
};

// maps path_hash -> contents_hash, loaded from .watcher/ filenames.
const HashPairMap = std.HashMap(Digest, Digest, DigestContext, std.hash_map.default_max_load_percentage);
// maps path_hash -> original file path, loaded from .watcher/.index.
const IndexMap = std.HashMap(Digest, []const u8, DigestContext, std.hash_map.default_max_load_percentage);
const FileInfo = struct {
    path: [:0]const u8,
    contents_hash: Digest,
};
// maps path_hash -> FileInfo for all files found in the watched directory.
const CurrentFilesMap = std.HashMap(Digest, FileInfo, DigestContext, std.hash_map.default_max_load_percentage);

const hex_lut: [256]u8 = blk: {
    var table: [256]u8 = .{0xff} ** 256;
    var c: u8 = '0';
    while (c <= '9') : (c += 1) table[c] = c - '0';
    c = 'a';
    while (c <= 'f') : (c += 1) table[c] = c - 'a' + 10;
    c = 'A';
    while (c <= 'F') : (c += 1) table[c] = c - 'A' + 10;
    break :blk table;
};

inline fn parseHexDigest(hex: []const u8) ?Digest {
    if (hex.len != 64) return null;
    var out: Digest = undefined;
    var bad: u8 = 0;
    inline for (0..32) |i| {
        const hi = hex_lut[hex[i * 2]];
        const lo = hex_lut[hex[i * 2 + 1]];
        bad |= (hi | lo);
        out[i] = (hi << 4) | (lo & 0x0f);
    }
    if ((bad & 0xf0) != 0) return null;
    return out;
}

inline fn formatHashFilenameZ(path_digest: Digest, contents_digest: Digest) [129:0]u8 {
    var buf: [129:0]u8 = undefined;
    const slice: *[129]u8 = buf[0..129];
    slice[0..64].* = std.fmt.bytesToHex(path_digest, .lower);
    slice[64] = ':';
    slice[65..129].* = std.fmt.bytesToHex(contents_digest, .lower);
    buf[129] = 0;
    return buf;
}

// Fast single-allocation path join returning a null-terminated slice with exact
// std.fs.path.join semantics (child is a non-empty entry name without leading sep).
inline fn joinPathZ(allocator: std.mem.Allocator, parent: []const u8, child: []const u8) ![:0]u8 {
    if (parent.len == 0) {
        return allocator.dupeZ(u8, child);
    }
    const has_sep = std.fs.path.isSep(parent[parent.len - 1]);
    const sep_len: usize = @intFromBool(!has_sep);
    const total = parent.len + sep_len + child.len;
    const buf = try allocator.allocSentinel(u8, total, 0);
    @memcpy(buf[0..parent.len], parent);
    if (!has_sep) {
        buf[parent.len] = std.fs.path.sep;
    }
    @memcpy(buf[parent.len + sep_len .. total], child);
    return buf;
}

// Fast directory iterator using a 32 KiB getdents64 buffer on Linux (avoiding
// std.fs.Dir.Iterator's 1 KiB buffer and initial lseek syscall).
const FastDirIterator = if (builtin.os.tag == .linux) struct {
    fd: std.posix.fd_t,
    buf: [32768]u8 align(@alignOf(std.os.linux.dirent64)) = undefined,
    index: usize = 0,
    end_index: usize = 0,

    const Entry = struct {
        name: [:0]const u8,
        kind: std.fs.Dir.Entry.Kind,
    };

    fn init(dir: std.fs.Dir) @This() {
        return .{ .fd = dir.fd };
    }

    fn next(self: *@This()) !?Entry {
        while (true) {
            if (self.index >= self.end_index) {
                const rc = std.os.linux.getdents64(self.fd, &self.buf, self.buf.len);
                switch (std.os.linux.E.init(rc)) {
                    .SUCCESS => {},
                    .BADF, .FAULT, .NOTDIR => unreachable,
                    .NOENT => return null,
                    .INVAL => return error.Unexpected,
                    .ACCES => return error.AccessDenied,
                    .PERM => return error.PermissionDenied,
                    else => |err| return std.posix.unexpectedErrno(err),
                }
                if (rc == 0) return null;
                self.index = 0;
                self.end_index = rc;
            }
            const linux_entry: *align(1) std.os.linux.dirent64 = @ptrCast(&self.buf[self.index]);
            self.index += linux_entry.reclen;
            const name = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(&linux_entry.name)), 0);
            if (name.len == 1 and name[0] == '.') continue;
            if (name.len == 2 and name[0] == '.' and name[1] == '.') continue;

            const kind: std.fs.Dir.Entry.Kind = switch (linux_entry.type) {
                std.os.linux.DT.REG => .file,
                std.os.linux.DT.DIR => .directory,
                std.os.linux.DT.LNK => .sym_link,
                std.os.linux.DT.BLK => .block_device,
                std.os.linux.DT.CHR => .character_device,
                std.os.linux.DT.FIFO => .named_pipe,
                std.os.linux.DT.SOCK => .unix_domain_socket,
                else => .unknown,
            };
            return .{ .name = name, .kind = kind };
        }
    }
} else struct {
    inner: std.fs.Dir.Iterator,

    const Entry = std.fs.Dir.Entry;

    fn init(dir: std.fs.Dir) @This() {
        return .{ .inner = dir.iterateAssumeFirstIteration() };
    }

    fn next(self: *@This()) !?Entry {
        return self.inner.next();
    }
};

const StateLoaderCtx = struct {
    allocator: std.mem.Allocator,
    watcher_dir_handle: std.fs.Dir,
    prev_state: HashPairMap,
    index_raw: ?[]u8 = null,
    err: ?anyerror = null,

    fn run(self: *StateLoaderCtx) void {
        self.runFallible() catch |e| {
            self.err = e;
        };
    }

    fn runFallible(self: *StateLoaderCtx) !void {
        // Read .watcher/.index into a single contiguous buffer.
        const raw = self.watcher_dir_handle.readFileAlloc(self.allocator, ".index", 100 * 1024 * 1024) catch |err| blk: {
            if (err == error.FileNotFound) break :blk null;
            return err;
        };
        self.index_raw = raw;

        // Pre-size prev_state using .index byte length (each entry is >= 66 bytes).
        if (raw) |d| {
            if (d.len >= 66) {
                const est: u32 = @intCast(@min(d.len / 68 + 8, std.math.maxInt(u32) / 2));
                try self.prev_state.ensureTotalCapacity(est);
            }
        }

        try populateWatcherStateFromDir(self.watcher_dir_handle, &self.prev_state);
    }
};

pub fn main() !void {
    const is_debug = builtin.mode == .Debug;
    var gpa = if (is_debug) std.heap.GeneralPurposeAllocator(.{}){} else {};
    defer if (is_debug) {
        _ = gpa.deinit();
    };
    const allocator = if (is_debug) gpa.allocator() else std.heap.smp_allocator;

    const args = try std.process.argsAlloc(allocator);
    defer if (is_debug) std.process.argsFree(allocator, args);

    var stdout_buf: [65536]u8 = undefined;
    var writer = std.fs.File.stdout().writer(&stdout_buf);
    const stdout = &writer.interface;

    if (args.len < 2) {
        try printHelp(stdout);
        std.process.exit(1);
    }
    const cmd = args[1];
    if (std.mem.eql(u8, cmd, "init")) {
        initWatcher() catch |err| {
            std.debug.print("Error initializing watcher: {any}\n", .{err});
            std.process.exit(1);
        };
        try stdout.print("Watcher initialized.\n", .{});
        try stdout.flush();
        return;
    } else if (std.mem.eql(u8, cmd, "help")) {
        try printHelp(stdout);
        return;
    } else if (std.mem.eql(u8, cmd, "clear") or std.mem.eql(u8, cmd, "clean")) {
        clearWatcher(allocator) catch |err| {
            std.debug.print("Error clearing watcher state: {any}\n", .{err});
            std.process.exit(1);
        };
        try stdout.print("Watcher state cleared.\n", .{});
        try stdout.flush();
        return;
    }

    // parse flags and directory path from remaining args.
    var include_hidden = false;
    var null_separated = false;
    var watch_path: ?[]const u8 = null;
    for (args[1..]) |arg| {
        if (std.mem.eql(u8, arg, "--hidden") or std.mem.eql(u8, arg, "-h")) {
            include_hidden = true;
        } else if (std.mem.eql(u8, arg, "--null") or std.mem.eql(u8, arg, "-0")) {
            null_separated = true;
        } else {
            watch_path = arg;
        }
    }
    if (watch_path == null) {
        try stdout.print("Error: no directory path provided.\n", .{});
        try stdout.flush();
        std.process.exit(1);
    }

    // Verify .watcher exists before walking the target directory.
    var watcher_dir_handle = std.fs.cwd().openDir(watcher_dir, .{ .iterate = true }) catch |err| {
        if (err == error.FileNotFound) {
            std.debug.print(
                "Error: '{s}' not found. Run `watcher init` first.\n",
                .{watcher_dir},
            );
            std.process.exit(1);
        }
        return err;
    };
    defer watcher_dir_handle.close();

    var root_dir = std.fs.cwd().openDir(watch_path.?, .{ .iterate = true }) catch |err| {
        std.debug.print("Unable to compute current files: {any}", .{err});
        std.process.exit(1);
    };
    // root_dir is closed inside computeCurrentFilesFromOpenDir.

    // Concurrently load .watcher/ state + .watcher/.index while walking & hashing watch_path.
    var loader_ctx = StateLoaderCtx{
        .allocator = allocator,
        .watcher_dir_handle = watcher_dir_handle,
        .prev_state = HashPairMap.init(allocator),
    };
    defer if (is_debug) {
        if (loader_ctx.index_raw) |raw| allocator.free(raw);
        loader_ctx.prev_state.deinit();
    };

    const loader_thread = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, StateLoaderCtx.run, .{&loader_ctx}) catch null;
    if (loader_thread == null) {
        loader_ctx.run();
    }

    var current = computeCurrentFilesFromOpenDir(allocator, watch_path.?, &root_dir, include_hidden) catch |err| {
        if (loader_thread) |t| t.join();
        std.debug.print("Unable to compute current files: {any}", .{err});
        std.process.exit(1);
    };
    defer if (is_debug) freeCurrentMap(allocator, &current);

    if (loader_thread) |t| t.join();
    if (loader_ctx.err) |err| return err;

    // collect changed paths.
    var changed_paths: std.ArrayList([]const u8) = .empty;
    defer if (is_debug) changed_paths.deinit(allocator);

    // added / modified files.
    var curr_it = current.iterator();
    while (curr_it.next()) |e| {
        const path_hash = e.key_ptr.*;
        const info = e.value_ptr.*;
        if (loader_ctx.prev_state.get(path_hash)) |old_hash| {
            if (!std.mem.eql(u8, &old_hash, &info.contents_hash)) {
                try changed_paths.append(allocator, info.path);
            }
        } else {
            try changed_paths.append(allocator, info.path);
        }
    }

    // deleted files: scan .index lines directly without building an intermediate HashMap.
    if (loader_ctx.index_raw) |data| {
        var lines = std.mem.splitScalar(u8, data, '\n');
        while (lines.next()) |line| {
            const trimmed = std.mem.trim(u8, line, " \r");
            if (trimmed.len == 0) continue;
            const sp = std.mem.indexOfScalar(u8, trimmed, ' ') orelse continue;
            const path_digest = parseHexDigest(trimmed[0..sp]) orelse continue;
            if (!current.contains(path_digest)) {
                try changed_paths.append(allocator, trimmed[sp + 1 ..]);
            }
        }
    }

    if (changed_paths.items.len > 0) {
        try updateWatcherStateWithDir(allocator, watcher_dir_handle, &loader_ctx.prev_state, &current);
        if (null_separated) {
            for (changed_paths.items) |path| {
                try stdout.writeAll(path);
                try stdout.writeByte(0);
            }
            try stdout.flush();
        } else {
            for (changed_paths.items, 0..) |path, i| {
                if (i > 0) try stdout.writeByte(' ');
                try stdout.writeAll(path);
            }
            try stdout.writeByte('\n');
            try stdout.flush();
        }
    }
}

// Returns true if any component of a path (separated by / or \) starts with '.'.
fn hasHiddenComponent(path: []const u8) bool {
    var i: usize = 0;
    var at_component_start = true;
    while (i < path.len) : (i += 1) {
        const c = path[i];
        if (c == '/' or c == '\\') {
            at_component_start = true;
        } else {
            if (at_component_start and c == '.') return true;
            at_component_start = false;
        }
    }
    return false;
}

fn freeStrMap(allocator: std.mem.Allocator, map: anytype) void {
    const MapType = @TypeOf(map.*);
    if (MapType == HashPairMap) {
        map.deinit();
    } else if (MapType == IndexMap) {
        var it = map.iterator();
        while (it.next()) |e| {
            allocator.free(e.value_ptr.*);
        }
        map.deinit();
    } else {
        var it = map.iterator();
        while (it.next()) |e| {
            allocator.free(e.key_ptr.*);
            allocator.free(e.value_ptr.*);
        }
        map.deinit();
    }
}

// hashBytesDigest returns the raw 32-byte SHA-256 digest of an arbitrary byte slice.
inline fn hashBytesDigest(bytes: []const u8) Digest {
    var digest: Digest = undefined;
    std.crypto.hash.sha2.Sha256.hash(bytes, &digest, .{});
    return digest;
}

// hashFileAtZ hashes a file relative to dir_fd (or AT.FDCWD) using a null-terminated path,
// avoiding extra path-copy buffers and resolving directly from the open directory handle.
fn hashFileAtZ(dir: std.fs.Dir, path_z: [:0]const u8, read_buf: []u8) !Digest {
    if (builtin.os.tag == .linux) {
        const flags: std.os.linux.O = .{ .ACCMODE = .RDONLY, .CLOEXEC = true };
        const rc = std.os.linux.openat(dir.fd, path_z.ptr, flags, 0);
        switch (std.os.linux.E.init(rc)) {
            .SUCCESS => {},
            .ACCES => return error.AccessDenied,
            .PERM => return error.PermissionDenied,
            .NOENT => return error.FileNotFound,
            .ISDIR => return error.IsDir,
            .LOOP => return error.SymLinkLoop,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NAMETOOLONG => return error.NameTooLong,
            .NOMEM => return error.SystemResources,
            else => |err| return std.posix.unexpectedErrno(err),
        }
        const fd: std.posix.fd_t = @intCast(rc);
        defer _ = std.os.linux.close(fd);

        var h = std.crypto.hash.sha2.Sha256.init(.{});
        while (true) {
            const n = std.os.linux.read(fd, read_buf.ptr, read_buf.len);
            switch (std.os.linux.E.init(n)) {
                .SUCCESS => {},
                .INTR => continue,
                .ISDIR => return error.IsDir,
                else => |err| return std.posix.unexpectedErrno(err),
            }
            if (n == 0) break;
            h.update(read_buf[0..n]);
        }
        var digest: Digest = undefined;
        h.final(&digest);
        return digest;
    } else {
        const file = try dir.openFileZ(path_z, .{});
        defer file.close();
        var h = std.crypto.hash.sha2.Sha256.init(.{});
        while (true) {
            const n = try file.read(read_buf);
            if (n == 0) break;
            h.update(read_buf[0..n]);
        }
        var digest: Digest = undefined;
        h.final(&digest);
        return digest;
    }
}

const HashedEntry = struct {
    path_hash: Digest,
    path: [:0]u8,
    contents_hash: Digest,
};

const WalkPool = struct {
    allocator: std.mem.Allocator,
    include_hidden: bool,
    total_workers: usize,

    mutex: std.Thread.Mutex = .{},
    cond: std.Thread.Condition = .{},
    dirs_queue: std.ArrayList([:0]u8) = .empty,
    files_queue: std.ArrayList([:0]u8) = .empty,
    active_busy: usize = 0,
    queued_dirs: std.atomic.Value(usize) = .init(0),
    abort_err: ?anyerror = null,

    fn workerMain(self: *WalkPool, results: *std.ArrayList(HashedEntry)) void {
        var read_buf: [65536]u8 = undefined;
        var local_batch: [16][:0]u8 = undefined;

        while (true) {
            self.mutex.lock();
            while (true) {
                if (self.abort_err != null) {
                    self.mutex.unlock();
                    return;
                }
                if (self.dirs_queue.items.len > 0) {
                    const sub_path = self.dirs_queue.pop().?;
                    self.queued_dirs.store(self.dirs_queue.items.len, .monotonic);
                    self.active_busy += 1;
                    self.mutex.unlock();

                    self.processSubdir(sub_path, &read_buf, results);
                    break;
                }
                if (self.files_queue.items.len > 0) {
                    const avail = self.files_queue.items.len;
                    const denom = self.total_workers * 2;
                    const take = @max(@as(usize, 1), @min(local_batch.len, (avail + denom - 1) / denom));
                    const start = avail - take;
                    @memcpy(local_batch[0..take], self.files_queue.items[start..avail]);
                    self.files_queue.items.len = start;
                    self.active_busy += 1;
                    self.mutex.unlock();

                    self.processFileBatch(local_batch[0..take], &read_buf, results);
                    break;
                }
                if (self.active_busy == 0) {
                    self.cond.broadcast();
                    self.mutex.unlock();
                    return;
                }
                self.cond.wait(&self.mutex);
            }
        }
    }

    fn processSubdir(
        self: *WalkPool,
        sub_path: [:0]u8,
        read_buf: *[65536]u8,
        results: *std.ArrayList(HashedEntry),
    ) void {
        defer self.allocator.free(sub_path);

        var local_dirs: std.ArrayList([:0]u8) = .empty;
        var local_files: std.ArrayList([:0]u8) = .empty;

        const err_opt: ?anyerror = blk: {
            var dir = std.fs.cwd().openDirZ(sub_path, .{ .iterate = true }) catch |e| break :blk e;
            defer dir.close();

            var it = FastDirIterator.init(dir);
            while (it.next() catch |e| break :blk e) |entry| {
                if (!self.include_hidden and hasHiddenComponent(entry.name)) continue;
                if (entry.kind == .directory) {
                    const child = joinPathZ(self.allocator, sub_path, entry.name) catch |e| break :blk e;
                    local_dirs.append(self.allocator, child) catch |e| {
                        self.allocator.free(child);
                        break :blk e;
                    };
                    if (self.queued_dirs.load(.monotonic) < self.total_workers and local_dirs.items.len >= 2) {
                        if (self.flushDiscovered(&local_dirs, &local_files)) |flush_err| break :blk flush_err;
                    }
                } else if (entry.kind == .file) {
                    const full = joinPathZ(self.allocator, sub_path, entry.name) catch |e| break :blk e;
                    // When enough directories remain queued for all workers, hash directly via
                    // openat(dir.fd, entry.name) with zero queue overhead; near the tail (or in
                    // flat/shallow trees), spill files to files_queue to eliminate stragglers.
                    if (self.queued_dirs.load(.monotonic) >= self.total_workers) {
                        const contents_hash = hashFileAtZ(dir, entry.name, read_buf) catch |err| {
                            std.debug.print("Warning: could not hash {s}: {any}\n", .{ full, err });
                            self.allocator.free(full);
                            continue;
                        };
                        const path_hash = hashBytesDigest(full);
                        results.append(self.allocator, .{
                            .path_hash = path_hash,
                            .path = full,
                            .contents_hash = contents_hash,
                        }) catch |e| {
                            self.allocator.free(full);
                            break :blk e;
                        };
                    } else {
                        local_files.append(self.allocator, full) catch |e| {
                            self.allocator.free(full);
                            break :blk e;
                        };
                        if (local_files.items.len >= 16) {
                            if (self.flushDiscovered(&local_dirs, &local_files)) |flush_err| break :blk flush_err;
                        }
                    }
                }
            }
            break :blk null;
        };

        self.mutex.lock();
        defer self.mutex.unlock();

        self.active_busy -= 1;

        if (err_opt) |e| {
            for (local_dirs.items) |p| self.allocator.free(p);
            local_dirs.deinit(self.allocator);
            for (local_files.items) |p| self.allocator.free(p);
            local_files.deinit(self.allocator);
            if (self.abort_err == null) self.abort_err = e;
            self.cond.broadcast();
            return;
        }

        const added = local_dirs.items.len + local_files.items.len;
        if (added > 0 and self.abort_err == null) {
            self.dirs_queue.appendSlice(self.allocator, local_dirs.items) catch |e| {
                for (local_dirs.items) |p| self.allocator.free(p);
                for (local_files.items) |p| self.allocator.free(p);
                local_dirs.deinit(self.allocator);
                local_files.deinit(self.allocator);
                self.abort_err = e;
                self.cond.broadcast();
                return;
            };
            self.queued_dirs.store(self.dirs_queue.items.len, .monotonic);
            self.files_queue.appendSlice(self.allocator, local_files.items) catch |e| {
                for (local_files.items) |p| self.allocator.free(p);
                local_dirs.deinit(self.allocator);
                local_files.deinit(self.allocator);
                self.abort_err = e;
                self.cond.broadcast();
                return;
            };
        } else if (self.abort_err != null) {
            for (local_dirs.items) |p| self.allocator.free(p);
            for (local_files.items) |p| self.allocator.free(p);
        }
        local_dirs.deinit(self.allocator);
        local_files.deinit(self.allocator);

        if (self.abort_err != null) {
            self.cond.broadcast();
        } else if (added > 1) {
            self.cond.broadcast();
        } else if (added == 1) {
            self.cond.signal();
        } else if (self.active_busy == 0 and self.dirs_queue.items.len == 0 and self.files_queue.items.len == 0) {
            self.cond.broadcast();
        }
    }

    fn flushDiscovered(
        self: *WalkPool,
        local_dirs: *std.ArrayList([:0]u8),
        local_files: *std.ArrayList([:0]u8),
    ) ?anyerror {
        self.mutex.lock();
        defer self.mutex.unlock();

        if (self.abort_err) |e| return e;

        if (local_dirs.items.len > 0) {
            self.dirs_queue.appendSlice(self.allocator, local_dirs.items) catch |e| return e;
            self.queued_dirs.store(self.dirs_queue.items.len, .monotonic);
            local_dirs.clearRetainingCapacity();
        }
        if (local_files.items.len > 0) {
            self.files_queue.appendSlice(self.allocator, local_files.items) catch |e| return e;
            local_files.clearRetainingCapacity();
        }
        self.cond.broadcast();
        return null;
    }

    fn processFileBatch(
        self: *WalkPool,
        batch: []const [:0]u8,
        read_buf: *[65536]u8,
        results: *std.ArrayList(HashedEntry),
    ) void {
        const cwd = std.fs.cwd();
        var oom_err: ?anyerror = null;
        for (batch, 0..) |full_path, idx| {
            if (oom_err != null) {
                self.allocator.free(full_path);
                continue;
            }
            const contents_hash = hashFileAtZ(cwd, full_path, read_buf) catch |err| {
                std.debug.print("Warning: could not hash {s}: {any}\n", .{ full_path, err });
                self.allocator.free(full_path);
                continue;
            };
            const path_hash = hashBytesDigest(full_path);
            results.append(self.allocator, .{
                .path_hash = path_hash,
                .path = full_path,
                .contents_hash = contents_hash,
            }) catch |e| {
                self.allocator.free(full_path);
                oom_err = e;
                for (batch[idx + 1 ..]) |rem| self.allocator.free(rem);
                break;
            };
        }

        self.mutex.lock();
        self.active_busy -= 1;
        if (oom_err) |e| {
            if (self.abort_err == null) self.abort_err = e;
            self.cond.broadcast();
        } else if (self.active_busy == 0 and self.dirs_queue.items.len == 0 and self.files_queue.items.len == 0) {
            self.cond.broadcast();
        }
        self.mutex.unlock();
    }
};

// computeCurrentFiles walks dir_path and returns a map of
//   path_hash -> { original_path, contents_hash }
// skipping the .watcher/ subdirectory.
fn computeCurrentFiles(allocator: std.mem.Allocator, dir_path: []const u8, include_hidden: bool) !CurrentFilesMap {
    var root_dir = try std.fs.cwd().openDir(dir_path, .{ .iterate = true });
    return computeCurrentFilesFromOpenDir(allocator, dir_path, &root_dir, include_hidden);
}

fn computeCurrentFilesFromOpenDir(
    allocator: std.mem.Allocator,
    dir_path: []const u8,
    root_dir: *std.fs.Dir,
    include_hidden: bool,
) !CurrentFilesMap {
    var tsa: std.heap.ThreadSafeAllocator = .{ .child_allocator = allocator };
    const work_alloc = if (allocator.vtable == std.heap.smp_allocator.vtable) allocator else tsa.allocator();

    var pool = WalkPool{
        .allocator = work_alloc,
        .include_hidden = include_hidden,
        .total_workers = 1,
    };
    defer {
        for (pool.dirs_queue.items) |p| work_alloc.free(p);
        pool.dirs_queue.deinit(work_alloc);
        for (pool.files_queue.items) |p| work_alloc.free(p);
        pool.files_queue.deinit(work_alloc);
    }

    // Scan the root directory first (pruning top-level ".watcher" and dotfiles).
    {
        defer root_dir.close();
        var it = FastDirIterator.init(root_dir.*);
        while (try it.next()) |entry| {
            if (std.mem.eql(u8, entry.name, watcher_dir)) continue;
            if (!include_hidden and hasHiddenComponent(entry.name)) continue;
            if (entry.kind == .directory) {
                const sub = try joinPathZ(work_alloc, dir_path, entry.name);
                errdefer work_alloc.free(sub);
                try pool.dirs_queue.append(work_alloc, sub);
            } else if (entry.kind == .file) {
                const full = try joinPathZ(work_alloc, dir_path, entry.name);
                errdefer work_alloc.free(full);
                try pool.files_queue.append(work_alloc, full);
            }
        }
    }

    // Fast single-threaded path for tiny flat directories (avoids thread-spawn overhead).
    if (pool.dirs_queue.items.len == 0 and pool.files_queue.items.len <= 4) {
        var files = CurrentFilesMap.init(allocator);
        errdefer freeCurrentMap(allocator, &files);
        if (pool.files_queue.items.len > 0) {
            try files.ensureTotalCapacity(@intCast(pool.files_queue.items.len));
        }
        const cwd = std.fs.cwd();
        var read_buf: [65536]u8 = undefined;
        while (pool.files_queue.pop()) |full_path| {
            const contents_hash = hashFileAtZ(cwd, full_path, &read_buf) catch |err| {
                std.debug.print("Warning: could not hash {s}: {any}\n", .{ full_path, err });
                work_alloc.free(full_path);
                continue;
            };
            const path_hash = hashBytesDigest(full_path);
            const gop = try files.getOrPut(path_hash);
            if (gop.found_existing) {
                work_alloc.free(gop.value_ptr.path);
            }
            gop.value_ptr.* = .{ .path = full_path, .contents_hash = contents_hash };
        }
        return files;
    }

    const max_threads: usize = 32;
    const cpu_count = std.Thread.getCpuCount() catch 4;
    const desired_workers: usize = if (pool.dirs_queue.items.len == 0)
        @min(@min(cpu_count, max_threads), (pool.files_queue.items.len + 1) / 2)
    else
        @min(@max(cpu_count, 1), max_threads);

    pool.total_workers = @max(@as(usize, 1), desired_workers);
    pool.queued_dirs.store(pool.dirs_queue.items.len, .monotonic);

    var owned_paths: [max_threads]std.ArrayList(HashedEntry) = [_]std.ArrayList(HashedEntry){.empty} ** max_threads;
    var owned_mask: [max_threads]bool = [_]bool{true} ** max_threads;
    defer {
        for (&owned_paths, 0..) |*list, idx| {
            if (owned_mask[idx]) {
                for (list.items) |item| work_alloc.free(item.path);
            }
            list.deinit(work_alloc);
        }
    }

    var threads: [max_threads]std.Thread = undefined;
    var spawned: usize = 0;
    while (spawned + 1 < pool.total_workers) : (spawned += 1) {
        threads[spawned] = std.Thread.spawn(
            .{ .stack_size = 512 * 1024 },
            WalkPool.workerMain,
            .{ &pool, &owned_paths[spawned + 1] },
        ) catch break;
    }
    pool.total_workers = spawned + 1;

    // Participate on the calling thread as worker 0.
    pool.workerMain(&owned_paths[0]);

    for (threads[0..spawned]) |t| t.join();

    if (pool.abort_err) |e| return e;

    var total_hashed: usize = 0;
    for (owned_paths[0 .. spawned + 1]) |list| {
        total_hashed += list.items.len;
    }

    var files = CurrentFilesMap.init(allocator);
    errdefer freeCurrentMap(allocator, &files);
    if (total_hashed > 0) {
        try files.ensureTotalCapacity(@intCast(@min(total_hashed, std.math.maxInt(u32) / 2)));
    }

    for (owned_paths[0 .. spawned + 1], 0..) |*list, idx| {
        owned_mask[idx] = false;
        for (list.items) |item| {
            const gop = files.getOrPutAssumeCapacity(item.path_hash);
            if (gop.found_existing) {
                work_alloc.free(gop.value_ptr.path);
            }
            gop.value_ptr.* = .{ .path = item.path, .contents_hash = item.contents_hash };
        }
    }

    return files;
}

fn populateWatcherStateFromDir(dir: std.fs.Dir, state: *HashPairMap) !void {
    var it = FastDirIterator.init(dir);
    while (try it.next()) |entry| {
        if (entry.kind != .file) continue;
        if (entry.name.len == 0 or entry.name[0] == '.') continue; // skip .index
        if (entry.name.len != 129 or entry.name[64] != ':') continue;
        const path_digest = parseHexDigest(entry.name[0..64]) orelse continue;
        const contents_digest = parseHexDigest(entry.name[65..129]) orelse continue;
        try state.put(path_digest, contents_digest);
    }
}

// loadWatcherState scans .watcher/ and builds path_hash -> contents_hash from
// each filename formatted as "<path_hash>:<contents_hash>".
fn loadWatcherState(allocator: std.mem.Allocator) !HashPairMap {
    var state = HashPairMap.init(allocator);
    errdefer state.deinit();
    var dir = try std.fs.cwd().openDir(watcher_dir, .{ .iterate = true });
    defer dir.close();
    try populateWatcherStateFromDir(dir, &state);
    return state;
}

// loadIndex reads .watcher/.index and builds path_hash -> original_path.
// each line is: "<path_hash> <original_path>"
fn loadIndex(allocator: std.mem.Allocator) !IndexMap {
    var index = IndexMap.init(allocator);
    errdefer freeStrMap(allocator, &index);
    const data = std.fs.cwd().readFileAlloc(allocator, index_path, 100 * 1024 * 1024) catch |err| {
        if (err == error.FileNotFound) return index;
        return err;
    };
    defer allocator.free(data);

    if (data.len >= 66) {
        const est: u32 = @intCast(@min(data.len / 68 + 8, std.math.maxInt(u32) / 2));
        try index.ensureTotalCapacity(est);
    }

    var lines = std.mem.splitScalar(u8, data, '\n');
    while (lines.next()) |line| {
        const trimmed = std.mem.trim(u8, line, " \r");
        if (trimmed.len == 0) continue;
        const sp = std.mem.indexOfScalar(u8, trimmed, ' ') orelse continue;
        const path_digest = parseHexDigest(trimmed[0..sp]) orelse continue;
        const orig_path = try allocator.dupe(u8, trimmed[sp + 1 ..]);
        errdefer allocator.free(orig_path);
        const gop = try index.getOrPut(path_digest);
        if (gop.found_existing) {
            allocator.free(gop.value_ptr.*);
        }
        gop.value_ptr.* = orig_path;
    }
    return index;
}

inline fn createEmptyStateFile(wd: std.fs.Dir, filename_z: [:0]const u8) !void {
    if (builtin.os.tag == .linux) {
        const rc = std.os.linux.syscall4(
            .mknodat,
            @as(usize, @bitCast(@as(isize, wd.fd))),
            @intFromPtr(filename_z.ptr),
            std.os.linux.S.IFREG | 0o666,
            0,
        );
        switch (std.os.linux.E.init(rc)) {
            .SUCCESS, .EXIST => return,
            else => {},
        }
    }
    const f = try wd.createFileZ(filename_z, .{});
    f.close();
}

inline fn deleteStateFileWarn(wd: std.fs.Dir, filename_z: [:0]const u8) void {
    std.posix.unlinkatZ(wd.fd, filename_z, 0) catch |err| {
        std.debug.print("Warning: could not remove {s}: {any}\n", .{ filename_z, err });
    };
}

const StateFileMutationCtx = struct {
    wd: std.fs.Dir,
    to_delete: []const [2]Digest,
    to_create: []const [2]Digest,
    del_idx: std.atomic.Value(usize) = .init(0),
    crt_idx: std.atomic.Value(usize) = .init(0),
    err_atomic: std.atomic.Value(u8) = .init(0),
    first_err: ?anyerror = null,
    err_mutex: std.Thread.Mutex = .{},

    fn worker(self: *StateFileMutationCtx) void {
        const chunk: usize = 32;
        while (true) {
            const start = self.del_idx.fetchAdd(chunk, .monotonic);
            if (start >= self.to_delete.len) break;
            const end = @min(start + chunk, self.to_delete.len);
            for (self.to_delete[start..end]) |pair| {
                const name_z = formatHashFilenameZ(pair[0], pair[1]);
                deleteStateFileWarn(self.wd, &name_z);
            }
        }
        while (self.err_atomic.load(.monotonic) == 0) {
            const start = self.crt_idx.fetchAdd(chunk, .monotonic);
            if (start >= self.to_create.len) break;
            const end = @min(start + chunk, self.to_create.len);
            for (self.to_create[start..end]) |pair| {
                const name_z = formatHashFilenameZ(pair[0], pair[1]);
                createEmptyStateFile(self.wd, &name_z) catch |e| {
                    self.err_mutex.lock();
                    if (self.first_err == null) self.first_err = e;
                    self.err_atomic.store(1, .monotonic);
                    self.err_mutex.unlock();
                    return;
                };
            }
        }
    }
};

// updateWatcherState removes stale hash files, creates new hash files for
// new/changed entries, and rewrites .watcher/.index to reflect current_files.
fn updateWatcherState(
    allocator: std.mem.Allocator,
    prev_state: *const HashPairMap,
    current_files: *const CurrentFilesMap,
) !void {
    var wd = std.fs.cwd().openDir(watcher_dir, .{}) catch |err| {
        std.debug.print(
            "Error: {any}.\nPlease run `watcher init` to generate necessary files.\n",
            .{err},
        );
        std.process.exit(1);
    };
    defer wd.close();
    try updateWatcherStateWithDir(allocator, wd, prev_state, current_files);
}

fn updateWatcherStateWithDir(
    allocator: std.mem.Allocator,
    wd: std.fs.Dir,
    prev_state: *const HashPairMap,
    current_files: *const CurrentFilesMap,
) !void {
    var to_delete: std.ArrayList([2]Digest) = .empty;
    defer to_delete.deinit(allocator);
    var to_create: std.ArrayList([2]Digest) = .empty;
    defer to_create.deinit(allocator);

    var prev_it = prev_state.iterator();
    while (prev_it.next()) |e| {
        const path_hash = e.key_ptr.*;
        const old_hash = e.value_ptr.*;
        const stale = if (current_files.get(path_hash)) |info|
            !std.mem.eql(u8, &info.contents_hash, &old_hash)
        else
            true;
        if (stale) {
            try to_delete.append(allocator, .{ path_hash, old_hash });
        }
    }

    var curr_it = current_files.iterator();
    while (curr_it.next()) |e| {
        const path_hash = e.key_ptr.*;
        const info = e.value_ptr.*;
        const changed = if (prev_state.get(path_hash)) |old_hash|
            !std.mem.eql(u8, &old_hash, &info.contents_hash)
        else
            true;
        if (changed) {
            try to_create.append(allocator, .{ path_hash, info.contents_hash });
        }
    }

    const total_ops = to_delete.items.len + to_create.items.len;
    if (total_ops < 128) {
        for (to_delete.items) |pair| {
            const name_z = formatHashFilenameZ(pair[0], pair[1]);
            deleteStateFileWarn(wd, &name_z);
        }
        for (to_create.items) |pair| {
            const name_z = formatHashFilenameZ(pair[0], pair[1]);
            try createEmptyStateFile(wd, &name_z);
        }
    } else {
        var ctx = StateFileMutationCtx{
            .wd = wd,
            .to_delete = to_delete.items,
            .to_create = to_create.items,
        };
        const cpu_count = std.Thread.getCpuCount() catch 4;
        const max_helpers: usize = 7; // up to 8 threads total
        const target_helpers = @min(max_helpers, @min(cpu_count -| 1, total_ops / 64));
        var threads: [max_helpers]std.Thread = undefined;
        var spawned: usize = 0;
        while (spawned < target_helpers) : (spawned += 1) {
            threads[spawned] = std.Thread.spawn(
                .{ .stack_size = 256 * 1024 },
                StateFileMutationCtx.worker,
                .{&ctx},
            ) catch break;
        }
        ctx.worker();
        for (threads[0..spawned]) |t| t.join();
        if (ctx.first_err) |e| return e;
    }

    // rewrite .index atomically: write to a temp file then rename into place.
    {
        const tmp_file = try wd.createFile(".index.tmp", .{});
        errdefer wd.deleteFile(".index.tmp") catch {};
        var buf: [65536]u8 = undefined;
        var bw = tmp_file.writer(&buf);
        const w = &bw.interface;
        var idx_it = current_files.iterator();
        while (idx_it.next()) |e| {
            const hex = std.fmt.bytesToHex(e.key_ptr.*, .lower);
            try w.writeAll(&hex);
            try w.writeByte(' ');
            try w.writeAll(e.value_ptr.*.path);
            try w.writeByte('\n');
        }
        try w.flush();
        tmp_file.close();
    }
    try wd.rename(".index.tmp", ".index");
}

fn initWatcher() !void {
    std.fs.cwd().makeDir(watcher_dir) catch |err| {
        if (err != error.PathAlreadyExists) return err;
    };
    const index_file = try std.fs.cwd().createFile(index_path, .{});
    index_file.close();
}

const ClearDeleteCtx = struct {
    dir_fd: std.posix.fd_t,
    arena: []const u8,
    offsets: []const usize,
    next_idx: std.atomic.Value(usize) = .init(0),

    fn worker(self: *ClearDeleteCtx) void {
        const chunk: usize = 32;
        while (true) {
            const start = self.next_idx.fetchAdd(chunk, .monotonic);
            if (start >= self.offsets.len) break;
            const end = @min(start + chunk, self.offsets.len);
            for (self.offsets[start..end]) |off| {
                const name_z = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(self.arena.ptr + off)), 0);
                std.posix.unlinkatZ(self.dir_fd, name_z, 0) catch |err| {
                    std.debug.print("Warning: could not delete {s}: {any}\n", .{ name_z, err });
                };
            }
        }
    }
};

// clearWatcher deletes all hash files from .watcher/ and empties .index,
// so the next run treats every file as new.
fn clearWatcher(allocator: std.mem.Allocator) !void {
    var dir = try std.fs.cwd().openDir(watcher_dir, .{ .iterate = true });
    defer dir.close();

    // Pack null-terminated names into a single contiguous buffer instead of per-file allocations.
    var name_arena: std.ArrayList(u8) = .empty;
    defer name_arena.deinit(allocator);
    var offsets: std.ArrayList(usize) = .empty;
    defer offsets.deinit(allocator);

    var it = FastDirIterator.init(dir);
    while (try it.next()) |entry| {
        if (entry.kind != .file) continue;
        if (entry.name.len == 0 or entry.name[0] == '.') continue;
        const off = name_arena.items.len;
        try name_arena.ensureUnusedCapacity(allocator, entry.name.len + 1);
        name_arena.appendSliceAssumeCapacity(entry.name);
        name_arena.appendAssumeCapacity(0);
        try offsets.append(allocator, off);
    }

    if (offsets.items.len < 128) {
        for (offsets.items) |off| {
            const name_z = std.mem.sliceTo(@as([*:0]const u8, @ptrCast(name_arena.items.ptr + off)), 0);
            dir.deleteFileZ(name_z) catch |err| {
                std.debug.print("Warning: could not delete {s}: {any}\n", .{ name_z, err });
            };
        }
    } else {
        var ctx = ClearDeleteCtx{
            .dir_fd = dir.fd,
            .arena = name_arena.items,
            .offsets = offsets.items,
        };
        const cpu_count = std.Thread.getCpuCount() catch 4;
        const max_helpers: usize = 7;
        const target_helpers = @min(max_helpers, @min(cpu_count -| 1, offsets.items.len / 64));
        var threads: [max_helpers]std.Thread = undefined;
        var spawned: usize = 0;
        while (spawned < target_helpers) : (spawned += 1) {
            threads[spawned] = std.Thread.spawn(
                .{ .stack_size = 256 * 1024 },
                ClearDeleteCtx.worker,
                .{&ctx},
            ) catch break;
        }
        ctx.worker();
        for (threads[0..spawned]) |t| t.join();
    }

    const index_file = try dir.createFile(".index", .{});
    index_file.close();
}

fn printHelp(writer: anytype) !void {
    try writer.writeAll(
        \\Usage: watcher [options] <directory_path>
        \\       watcher <command>
        \\
        \\Options:
        \\  -h, --hidden  Include hidden files and directories (dotfiles).
        \\  -0, --null    Separate output paths with null bytes instead of spaces.
        \\
        \\Commands:
        \\  init   Create the .watcher/ state directory.
        \\  clear  Reset tracked state; next run treats every file as new.
        \\  help   Show this message.
        \\
        \\On each run, prints space-separated paths of changed files to stdout,
        \\then updates the stored state. Prints nothing if no changes are detected.
        \\Dotfiles are ignored by default.
        \\
    );
    try writer.flush();
}

// --- test helpers ---

fn freeCurrentMap(allocator: std.mem.Allocator, map: *CurrentFilesMap) void {
    var it = map.iterator();
    while (it.next()) |e| {
        allocator.free(e.value_ptr.*.path);
    }
    map.deinit();
}

fn collectChangedPaths(
    allocator: std.mem.Allocator,
    prev_state: *const HashPairMap,
    prev_index: *const IndexMap,
    current: *const CurrentFilesMap,
) !std.ArrayList([]const u8) {
    var list: std.ArrayList([]const u8) = .empty;
    var curr_it = current.iterator();
    while (curr_it.next()) |e| {
        if (prev_state.get(e.key_ptr.*)) |old_hash| {
            if (!std.mem.eql(u8, &old_hash, &e.value_ptr.*.contents_hash))
                try list.append(allocator, e.value_ptr.*.path);
        } else {
            try list.append(allocator, e.value_ptr.*.path);
        }
    }
    var idx_it = prev_index.iterator();
    while (idx_it.next()) |e| {
        if (!current.contains(e.key_ptr.*))
            try list.append(allocator, e.value_ptr.*);
    }
    return list;
}

// --- tests ---

test "initWatcher creates .watcher directory and .index file" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const orig = try std.fs.cwd().realpathAlloc(allocator, ".");
    defer allocator.free(orig);
    try std.posix.chdir(tmp_path);
    defer std.posix.chdir(orig) catch {};

    try initWatcher();

    var wdir = try tmp.dir.openDir(".watcher", .{});
    defer wdir.close();
    const idx = try tmp.dir.openFile(".watcher/.index", .{});
    idx.close();
}

test "first run reports all files as changed" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const orig = try std.fs.cwd().realpathAlloc(allocator, ".");
    defer allocator.free(orig);
    try std.posix.chdir(tmp_path);
    defer std.posix.chdir(orig) catch {};
    try initWatcher();
    var f = try tmp.dir.createFile("a.txt", .{});
    try f.writeAll("contents of a");
    f.close();
    f = try tmp.dir.createFile("b.txt", .{});
    try f.writeAll("contents of b");
    f.close();
    var prev_state = HashPairMap.init(allocator);
    defer freeStrMap(allocator, &prev_state);
    var prev_index = IndexMap.init(allocator);
    defer freeStrMap(allocator, &prev_index);
    var current = try computeCurrentFiles(allocator, ".", false);
    defer freeCurrentMap(allocator, &current);
    var changed = try collectChangedPaths(allocator, &prev_state, &prev_index, &current);
    defer changed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), changed.items.len);
}

test "second run with no changes reports nothing" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const orig = try std.fs.cwd().realpathAlloc(allocator, ".");
    defer allocator.free(orig);
    try std.posix.chdir(tmp_path);
    defer std.posix.chdir(orig) catch {};
    try initWatcher();
    var f = try tmp.dir.createFile("a.txt", .{});
    try f.writeAll("hello");
    f.close();
    // first run — populate state
    {
        var prev_state = HashPairMap.init(allocator);
        defer freeStrMap(allocator, &prev_state);
        var current = try computeCurrentFiles(allocator, ".", false);
        defer freeCurrentMap(allocator, &current);
        try updateWatcherState(allocator, &prev_state, &current);
    }
    // second run — nothing changed
    var prev_state = try loadWatcherState(allocator);
    defer freeStrMap(allocator, &prev_state);
    var prev_index = try loadIndex(allocator);
    defer freeStrMap(allocator, &prev_index);
    var current = try computeCurrentFiles(allocator, ".", false);
    defer freeCurrentMap(allocator, &current);
    var changed = try collectChangedPaths(allocator, &prev_state, &prev_index, &current);
    defer changed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), changed.items.len);
}

test "modified file is detected" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const orig = try std.fs.cwd().realpathAlloc(allocator, ".");
    defer allocator.free(orig);
    try std.posix.chdir(tmp_path);
    defer std.posix.chdir(orig) catch {};
    try initWatcher();
    var f = try tmp.dir.createFile("a.txt", .{});
    try f.writeAll("original");
    f.close();
    {
        var prev_state = HashPairMap.init(allocator);
        defer freeStrMap(allocator, &prev_state);
        var current = try computeCurrentFiles(allocator, ".", false);
        defer freeCurrentMap(allocator, &current);
        try updateWatcherState(allocator, &prev_state, &current);
    }
    f = try tmp.dir.createFile("a.txt", .{});
    try f.writeAll("modified content");
    f.close();
    var prev_state = try loadWatcherState(allocator);
    defer freeStrMap(allocator, &prev_state);
    var prev_index = try loadIndex(allocator);
    defer freeStrMap(allocator, &prev_index);
    var current = try computeCurrentFiles(allocator, ".", false);
    defer freeCurrentMap(allocator, &current);
    var changed = try collectChangedPaths(allocator, &prev_state, &prev_index, &current);
    defer changed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), changed.items.len);
    try std.testing.expect(std.mem.endsWith(u8, changed.items[0], "a.txt"));
}

test "new file is detected" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const orig = try std.fs.cwd().realpathAlloc(allocator, ".");
    defer allocator.free(orig);
    try std.posix.chdir(tmp_path);
    defer std.posix.chdir(orig) catch {};
    try initWatcher();
    var f = try tmp.dir.createFile("a.txt", .{});
    try f.writeAll("existing");
    f.close();
    {
        var prev_state = HashPairMap.init(allocator);
        defer freeStrMap(allocator, &prev_state);
        var current = try computeCurrentFiles(allocator, ".", false);
        defer freeCurrentMap(allocator, &current);
        try updateWatcherState(allocator, &prev_state, &current);
    }
    f = try tmp.dir.createFile("b.txt", .{});
    try f.writeAll("brand new");
    f.close();
    var prev_state = try loadWatcherState(allocator);
    defer freeStrMap(allocator, &prev_state);
    var prev_index = try loadIndex(allocator);
    defer freeStrMap(allocator, &prev_index);
    var current = try computeCurrentFiles(allocator, ".", false);
    defer freeCurrentMap(allocator, &current);
    var changed = try collectChangedPaths(allocator, &prev_state, &prev_index, &current);
    defer changed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), changed.items.len);
    try std.testing.expect(std.mem.endsWith(u8, changed.items[0], "b.txt"));
}

test "deleted file is detected" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const orig = try std.fs.cwd().realpathAlloc(allocator, ".");
    defer allocator.free(orig);
    try std.posix.chdir(tmp_path);
    defer std.posix.chdir(orig) catch {};
    try initWatcher();
    var f = try tmp.dir.createFile("a.txt", .{});
    try f.writeAll("will be deleted");
    f.close();
    f = try tmp.dir.createFile("b.txt", .{});
    try f.writeAll("stays");
    f.close();
    {
        var prev_state = HashPairMap.init(allocator);
        defer freeStrMap(allocator, &prev_state);
        var current = try computeCurrentFiles(allocator, ".", false);
        defer freeCurrentMap(allocator, &current);
        try updateWatcherState(allocator, &prev_state, &current);
    }
    try tmp.dir.deleteFile("a.txt");
    var prev_state = try loadWatcherState(allocator);
    defer freeStrMap(allocator, &prev_state);
    var prev_index = try loadIndex(allocator);
    defer freeStrMap(allocator, &prev_index);
    var current = try computeCurrentFiles(allocator, ".", false);
    defer freeCurrentMap(allocator, &current);
    var changed = try collectChangedPaths(allocator, &prev_state, &prev_index, &current);
    defer changed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 1), changed.items.len);
    try std.testing.expect(std.mem.endsWith(u8, changed.items[0], "a.txt"));
}

test "hidden files excluded by default, included with flag" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const orig = try std.fs.cwd().realpathAlloc(allocator, ".");
    defer allocator.free(orig);
    try std.posix.chdir(tmp_path);
    defer std.posix.chdir(orig) catch {};
    try initWatcher();
    var f = try tmp.dir.createFile("visible.txt", .{});
    try f.writeAll("visible");
    f.close();
    f = try tmp.dir.createFile(".hidden", .{});
    try f.writeAll("hidden");
    f.close();
    var prev_state = HashPairMap.init(allocator);
    defer freeStrMap(allocator, &prev_state);
    var prev_index = IndexMap.init(allocator);
    defer freeStrMap(allocator, &prev_index);
    var without_hidden = try computeCurrentFiles(allocator, ".", false);
    defer freeCurrentMap(allocator, &without_hidden);
    try std.testing.expectEqual(@as(usize, 1), without_hidden.count());
    var with_hidden = try computeCurrentFiles(allocator, ".", true);
    defer freeCurrentMap(allocator, &with_hidden);
    try std.testing.expectEqual(@as(usize, 2), with_hidden.count());
}

test "concurrent traversal, state persistence, and clearWatcher across nested directories" {
    const allocator = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const tmp_path = try tmp.dir.realpathAlloc(allocator, ".");
    defer allocator.free(tmp_path);
    const orig = try std.fs.cwd().realpathAlloc(allocator, ".");
    defer allocator.free(orig);
    try std.posix.chdir(tmp_path);
    defer std.posix.chdir(orig) catch {};

    try initWatcher();

    // Create 300 visible files across 15 nested subdirectories + hidden subdirectories
    var d: usize = 0;
    while (d < 15) : (d += 1) {
        var dir_buf: [64]u8 = undefined;
        const sub = try std.fmt.bufPrint(&dir_buf, "pkg_{d}/nested", .{d});
        try tmp.dir.makePath(sub);
        var k: usize = 0;
        while (k < 20) : (k += 1) {
            var file_buf: [96]u8 = undefined;
            const fp = try std.fmt.bufPrint(&file_buf, "pkg_{d}/nested/file_{d}.txt", .{ d, k });
            var f = try tmp.dir.createFile(fp, .{});
            var content_buf: [64]u8 = undefined;
            const content = try std.fmt.bufPrint(&content_buf, "payload-{d}-{d}", .{ d, k });
            try f.writeAll(content);
            f.close();
        }
    }
    try tmp.dir.makePath(".git/objects/aa");
    {
        var hf = try tmp.dir.createFile(".git/objects/aa/secret", .{});
        try hf.writeAll("git-object");
        hf.close();
    }

    // First run: 300 visible files
    {
        var prev_state = HashPairMap.init(allocator);
        defer freeStrMap(allocator, &prev_state);
        var current = try computeCurrentFiles(allocator, ".", false);
        defer freeCurrentMap(allocator, &current);
        try std.testing.expectEqual(@as(usize, 300), current.count());
        try updateWatcherState(allocator, &prev_state, &current);
    }

    // Verify steady state (0 changes) and hidden inclusion (301 files)
    {
        var prev_state = try loadWatcherState(allocator);
        defer freeStrMap(allocator, &prev_state);
        try std.testing.expectEqual(@as(usize, 300), prev_state.count());
        var prev_index = try loadIndex(allocator);
        defer freeStrMap(allocator, &prev_index);
        try std.testing.expectEqual(@as(usize, 300), prev_index.count());

        var current = try computeCurrentFiles(allocator, ".", false);
        defer freeCurrentMap(allocator, &current);
        var changed = try collectChangedPaths(allocator, &prev_state, &prev_index, &current);
        defer changed.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 0), changed.items.len);

        var with_hidden = try computeCurrentFiles(allocator, ".", true);
        defer freeCurrentMap(allocator, &with_hidden);
        try std.testing.expectEqual(@as(usize, 301), with_hidden.count());
    }

    // Clear state (exercises parallel clearWatcher path since 300 >= 128)
    try clearWatcher(allocator);
    {
        var prev_state = try loadWatcherState(allocator);
        defer freeStrMap(allocator, &prev_state);
        try std.testing.expectEqual(@as(usize, 0), prev_state.count());
        var prev_index = try loadIndex(allocator);
        defer freeStrMap(allocator, &prev_index);
        try std.testing.expectEqual(@as(usize, 0), prev_index.count());
    }
}
