import Darwin

/// Extended ACL entries on the stores' folders and files (#533).
///
/// `chmod` leaves ACL entries in place, so a folder kept at 0700 and a file
/// kept at 0600 can still be readable by another account through an
/// allow-read entry, set directly or inherited from the folder above. The
/// stores clear every extended entry from what they keep private, and stop
/// the open when an entry cannot be removed.
public enum PrivateFileACL {
    /// How many extended ACL entries `path` carries, without following a
    /// symlink; nil when the system will not say.
    public static func entryCount(_ path: String) -> Int? {
        guard let acl = acl_get_link_np(path, ACL_TYPE_EXTENDED) else {
            // No ACL at all is reported as ENOENT.
            return errno == ENOENT ? 0 : nil
        }
        defer { acl_free(UnsafeMutableRawPointer(acl)) }
        var entry: acl_entry_t?
        var count = 0
        var which = ACL_FIRST_ENTRY.rawValue
        while acl_get_entry(acl, which, &entry) == 0 {
            count += 1
            which = ACL_NEXT_ENTRY.rawValue
        }
        return count
    }

    /// Removes every extended ACL entry from `path` (not following a
    /// symlink) and checks none is left. Returns nil when the path carries
    /// none afterwards, otherwise the reason it could not be cleared.
    public static func clear(_ path: String) -> String? {
        guard let count = entryCount(path) else { return "cannot read its ACL (\(String(cString: strerror(errno))))" }
        if count == 0 { return nil }
        guard let empty = acl_init(0) else { return "cannot build an empty ACL" }
        defer { acl_free(UnsafeMutableRawPointer(empty)) }
        if acl_set_link_np(path, ACL_TYPE_EXTENDED, empty) != 0 {
            return "cannot remove its ACL (\(String(cString: strerror(errno))))"
        }
        guard entryCount(path) == 0 else { return "its ACL did not clear" }
        return nil
    }
}
