const std = @import("std");

const Section = struct {
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
};

const ResourceItem = struct {
    type_label: []u8,
    name_label: []u8,
    lang_id: u32,
    size: u32,
    data_rva: u32,
    data_off: usize,
};

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    if (args.len < 2) {
        printUsage();
        return;
    }

    var file_path: ?[]const u8 = null;
    var dump_dir: ?[]const u8 = null;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printUsage();
            return;
        } else if (std.mem.eql(u8, arg, "--dump")) {
            if (i + 1 < args.len) {
                i += 1;
                dump_dir = args[i];
            }
        } else if (file_path == null) {
            file_path = arg;
        }
    }

    if (file_path == null) {
        printUsage();
        return;
    }

    try run(file_path.?, dump_dir, allocator);
}

fn printUsage() void {
    const usage =
        \\resxtract - PE Resource Extractor
        \\
        \\Usage: resxtract <pe_file> [options]
        \\
        \\Options:
        \\  --dump <dir>   Dump extracted resource blobs to directory
        \\  -h, --help     Show this help
        \\
        \\Examples:
        \\  resxtract C:\\Windows\\System32\\notepad.exe
        \\  resxtract sample.exe --dump out_resources
        \\
    ;
    std.debug.print("{s}", .{usage});
}

fn run(file_path: []const u8, dump_dir: ?[]const u8, allocator: std.mem.Allocator) !void {
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        std.debug.print("Error opening file: {}\n", .{err});
        return;
    };
    defer file.close();

    const file_size = (try file.stat()).size;
    const data = try file.readToEndAlloc(allocator, file_size);
    defer allocator.free(data);

    if (data.len < 0x100) {
        std.debug.print("Error: File too small\n", .{});
        return;
    }

    if (data[0] != 'M' or data[1] != 'Z') {
        std.debug.print("Error: Not a PE file\n", .{});
        return;
    }

    const pe_off = @as(usize, @intCast(try readU32(data, 0x3C)));
    if (pe_off + 4 > data.len or !std.mem.eql(u8, data[pe_off .. pe_off + 4], "PE\x00\x00")) {
        std.debug.print("Error: Invalid PE header\n", .{});
        return;
    }

    const coff_off = pe_off + 4;
    const sec_count = @as(usize, @intCast(try readU16(data, coff_off + 2)));
    const opt_size = @as(usize, @intCast(try readU16(data, coff_off + 16)));
    const opt_off = coff_off + 20;

    if (opt_off + opt_size > data.len) {
        std.debug.print("Error: Truncated optional header\n", .{});
        return;
    }

    const magic = try readU16(data, opt_off);
    const is_pe32_plus = magic == 0x20B;
    if (magic != 0x10B and magic != 0x20B) {
        std.debug.print("Error: Unsupported optional header magic 0x{x}\n", .{magic});
        return;
    }

    const dd_off = if (is_pe32_plus) opt_off + 0x70 else opt_off + 0x60;
    if (dd_off + 16 * 8 > data.len) {
        std.debug.print("Error: Data directory out of bounds\n", .{});
        return;
    }

    const res_rva = try readU32(data, dd_off + (2 * 8));
    const res_size = try readU32(data, dd_off + (2 * 8) + 4);

    const sec_table_off = opt_off + opt_size;
    if (sec_table_off + sec_count * 40 > data.len) {
        std.debug.print("Error: Truncated section table\n", .{});
        return;
    }

    var sections = try allocator.alloc(Section, sec_count);
    defer allocator.free(sections);

    var s: usize = 0;
    while (s < sec_count) : (s += 1) {
        const off = sec_table_off + s * 40;
        sections[s] = .{
            .virtual_size = try readU32(data, off + 8),
            .virtual_address = try readU32(data, off + 12),
            .size_of_raw_data = try readU32(data, off + 16),
            .pointer_to_raw_data = try readU32(data, off + 20),
        };
    }

    if (res_rva == 0 or res_size == 0) {
        std.debug.print("No resource directory found.\n", .{});
        return;
    }

    const res_base_off = rvaToOffset(res_rva, sections) orelse {
        std.debug.print("Error: Could not map resource RVA\n", .{});
        return;
    };

    std.debug.print("\n=== PE Resource Extractor ===\n", .{});
    std.debug.print("File:        {s}\n", .{file_path});
    std.debug.print("ResourceRVA: 0x{x}\n", .{res_rva});
    std.debug.print("ResourceSize:{d} bytes\n\n", .{res_size});

    var items: std.ArrayList(ResourceItem) = .empty;
    defer deinitItems(&items, allocator);

    try walkTypeLevel(data, res_base_off, 0, sections, &items, allocator);

    if (items.items.len == 0) {
        std.debug.print("No resource items parsed.\n", .{});
        return;
    }

    std.debug.print("Idx Type           Name           Lang   Size     DataRVA    Offset\n", .{});
    std.debug.print("--- -------------- -------------- ------ -------- ---------- --------\n", .{});

    for (items.items, 0..) |it, idx| {
        std.debug.print("{d: >3} {s: <14} {s: <14} {d: >6} {d: >8} 0x{x:0>8} 0x{x:0>6}\n", .{
            idx + 1,
            it.type_label,
            it.name_label,
            it.lang_id,
            it.size,
            it.data_rva,
            it.data_off,
        });
    }

    if (dump_dir) |out_dir| {
        try std.fs.cwd().makePath(out_dir);
        var dumped: usize = 0;

        for (items.items, 0..) |it, idx| {
            const end = it.data_off + @as(usize, @intCast(it.size));
            if (end > data.len) continue;

            const safe_type = try sanitizeName(it.type_label, allocator);
            defer allocator.free(safe_type);
            const safe_name = try sanitizeName(it.name_label, allocator);
            defer allocator.free(safe_name);

            const fname = try std.fmt.allocPrint(allocator, "{d:0>3}_{s}_{s}_{d}.bin", .{ idx + 1, safe_type, safe_name, it.lang_id });
            defer allocator.free(fname);

            const full_path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ out_dir, fname });
            defer allocator.free(full_path);

            const out = std.fs.cwd().createFile(full_path, .{}) catch continue;
            defer out.close();
            try out.writeAll(data[it.data_off..end]);
            dumped += 1;
        }

        std.debug.print("\nDumped: {d} resource blob(s) to {s}\n", .{ dumped, out_dir });
    }

    std.debug.print("\nTotal resources: {d}\n", .{items.items.len});
}

fn walkTypeLevel(
    data: []const u8,
    res_base_off: usize,
    dir_rel_off: u32,
    sections: []const Section,
    items: *std.ArrayList(ResourceItem),
    allocator: std.mem.Allocator,
) !void {
    const dir_off = res_base_off + @as(usize, @intCast(dir_rel_off));
    const entry_count = try getDirEntryCount(data, dir_off);

    var i: usize = 0;
    while (i < entry_count) : (i += 1) {
        const entry_off = dir_off + 16 + i * 8;
        if (entry_off + 8 > data.len) break;

        const name_or_id = try readU32(data, entry_off);
        const target = try readU32(data, entry_off + 4);

        if ((target & 0x80000000) == 0) continue;

        const type_label = try parseEntryName(data, res_base_off, name_or_id, true, allocator);
        defer allocator.free(type_label);

        try walkNameLevel(data, res_base_off, target & 0x7FFFFFFF, sections, type_label, items, allocator);
    }
}

fn walkNameLevel(
    data: []const u8,
    res_base_off: usize,
    dir_rel_off: u32,
    sections: []const Section,
    type_label: []const u8,
    items: *std.ArrayList(ResourceItem),
    allocator: std.mem.Allocator,
) !void {
    const dir_off = res_base_off + @as(usize, @intCast(dir_rel_off));
    const entry_count = try getDirEntryCount(data, dir_off);

    var i: usize = 0;
    while (i < entry_count) : (i += 1) {
        const entry_off = dir_off + 16 + i * 8;
        if (entry_off + 8 > data.len) break;

        const name_or_id = try readU32(data, entry_off);
        const target = try readU32(data, entry_off + 4);

        if ((target & 0x80000000) == 0) continue;

        const name_label = try parseEntryName(data, res_base_off, name_or_id, false, allocator);
        defer allocator.free(name_label);

        try walkLangLevel(data, res_base_off, target & 0x7FFFFFFF, sections, type_label, name_label, items, allocator);
    }
}

fn walkLangLevel(
    data: []const u8,
    res_base_off: usize,
    dir_rel_off: u32,
    sections: []const Section,
    type_label: []const u8,
    name_label: []const u8,
    items: *std.ArrayList(ResourceItem),
    allocator: std.mem.Allocator,
) !void {
    const dir_off = res_base_off + @as(usize, @intCast(dir_rel_off));
    const entry_count = try getDirEntryCount(data, dir_off);

    var i: usize = 0;
    while (i < entry_count) : (i += 1) {
        const entry_off = dir_off + 16 + i * 8;
        if (entry_off + 8 > data.len) break;

        const lang_name_or_id = try readU32(data, entry_off);
        const target = try readU32(data, entry_off + 4);

        const lang_id: u32 = if ((lang_name_or_id & 0x80000000) == 0)
            (lang_name_or_id & 0xFFFF)
        else
            0;

        if ((target & 0x80000000) != 0) {
            // Unexpected extra directory depth, skip for simplicity.
            continue;
        }

        const data_entry_off = res_base_off + @as(usize, @intCast(target & 0x7FFFFFFF));
        if (data_entry_off + 16 > data.len) continue;

        const data_rva = readU32(data, data_entry_off) catch continue;
        const size = readU32(data, data_entry_off + 4) catch continue;
        const file_off = rvaToOffset(data_rva, sections) orelse continue;

        const t = try allocator.dupe(u8, type_label);
        const n = try allocator.dupe(u8, name_label);

        try items.append(allocator, .{
            .type_label = t,
            .name_label = n,
            .lang_id = lang_id,
            .size = size,
            .data_rva = data_rva,
            .data_off = file_off,
        });
    }
}

fn parseEntryName(data: []const u8, res_base_off: usize, name_or_id: u32, is_type: bool, allocator: std.mem.Allocator) ![]u8 {
    if ((name_or_id & 0x80000000) != 0) {
        const rel = name_or_id & 0x7FFFFFFF;
        const off = res_base_off + @as(usize, @intCast(rel));
        if (off + 2 > data.len) return allocator.dupe(u8, "<name?>");

        const utf16_len = @as(usize, @intCast(try readU16(data, off)));
        if (off + 2 + utf16_len * 2 > data.len) return allocator.dupe(u8, "<name?>");

        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(allocator);

        var i: usize = 0;
        while (i < utf16_len) : (i += 1) {
            const wc = try readU16(data, off + 2 + i * 2);
            const ch: u8 = if (wc >= 0x20 and wc <= 0x7E) @as(u8, @intCast(wc)) else '_';
            try out.append(allocator, ch);
        }

        return out.toOwnedSlice(allocator);
    }

    const id = name_or_id & 0xFFFF;
    if (is_type) {
        const mapped = mapResourceType(id);
        if (mapped) |m| return allocator.dupe(u8, m);
        return std.fmt.allocPrint(allocator, "TYPE_{d}", .{id});
    }

    return std.fmt.allocPrint(allocator, "ID_{d}", .{id});
}

fn mapResourceType(id: u32) ?[]const u8 {
    return switch (id) {
        1 => "CURSOR",
        2 => "BITMAP",
        3 => "ICON",
        4 => "MENU",
        5 => "DIALOG",
        6 => "STRING",
        7 => "FONTDIR",
        8 => "FONT",
        9 => "ACCELERATOR",
        10 => "RCDATA",
        11 => "MESSAGETABLE",
        12 => "GROUP_CURSOR",
        14 => "GROUP_ICON",
        16 => "VERSION",
        24 => "MANIFEST",
        else => null,
    };
}

fn sanitizeName(name: []const u8, allocator: std.mem.Allocator) ![]u8 {
    var out = try allocator.alloc(u8, name.len);
    for (name, 0..) |c, i| {
        out[i] = if ((c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or (c >= '0' and c <= '9') or c == '_' or c == '-') c else '_';
    }
    return out;
}

fn deinitItems(items: *std.ArrayList(ResourceItem), allocator: std.mem.Allocator) void {
    for (items.items) |it| {
        allocator.free(it.type_label);
        allocator.free(it.name_label);
    }
    items.deinit(allocator);
}

fn getDirEntryCount(data: []const u8, dir_off: usize) !usize {
    if (dir_off + 16 > data.len) return error.OutOfBounds;
    const named = try readU16(data, dir_off + 12);
    const ids = try readU16(data, dir_off + 14);
    return @as(usize, @intCast(named)) + @as(usize, @intCast(ids));
}

fn rvaToOffset(rva: u32, sections: []const Section) ?usize {
    for (sections) |sec| {
        const start = sec.virtual_address;
        const span = if (sec.virtual_size > sec.size_of_raw_data) sec.virtual_size else sec.size_of_raw_data;
        const end = start + span;

        if (rva >= start and rva < end) {
            const delta = rva - start;
            if (delta >= sec.size_of_raw_data) return null;
            return @as(usize, @intCast(sec.pointer_to_raw_data + delta));
        }
    }
    return null;
}

fn readU16(data: []const u8, off: usize) !u16 {
    if (off + 2 > data.len) return error.OutOfBounds;
    return @as(u16, data[off]) | (@as(u16, data[off + 1]) << 8);
}

fn readU32(data: []const u8, off: usize) !u32 {
    if (off + 4 > data.len) return error.OutOfBounds;
    return @as(u32, data[off]) |
        (@as(u32, data[off + 1]) << 8) |
        (@as(u32, data[off + 2]) << 16) |
        (@as(u32, data[off + 3]) << 24);
}
