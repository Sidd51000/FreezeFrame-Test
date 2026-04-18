#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/fanotify.h>
#include <limits.h>
#include <string.h>

#define BUF_SIZE 4096

int main() {
    int fd = fanotify_init(FAN_CLOEXEC | FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME, O_RDONLY);
    if (fd < 0) {
        perror("fanotify_init");
        fprintf(stderr, "Note: fanotify requires root privileges (run with sudo) and a newer kernel.\n");
        exit(EXIT_FAILURE);
    }
    
    // Monitor the entire filesystem containing /tmp (which is likely the root fs)
    // FAN_RENAME is NOT supported with FAN_MARK_MOUNT, so we MUST use FAN_MARK_FILESYSTEM.
    int ret1 = fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                             FAN_OPEN | FAN_ACCESS | FAN_CLOSE_WRITE | FAN_CLOSE_NOWRITE | FAN_RENAME,
                             AT_FDCWD, "/tmp");
    if (ret1 < 0) perror("fanotify_mark (/tmp)");

    // In case the workspace is on a different filesystem, mark it too.
    int ret2 = fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                             FAN_OPEN | FAN_ACCESS | FAN_CLOSE_WRITE | FAN_CLOSE_NOWRITE | FAN_RENAME,
                             AT_FDCWD, "/home/sidd/testing_Copy/demo");
    if (ret2 < 0) perror("fanotify_mark (/demo)");

    // File descriptors to resolve kernel file handles
    int mnt1 = open("/tmp", O_RDONLY | O_DIRECTORY);
    int mnt2 = open("/home/sidd/testing_Copy/demo/vault", O_RDONLY | O_DIRECTORY);

    fprintf(stderr, "Advanced Monitoring started (Tracking Renames & Recursive Directories)\n");

    char buffer[BUF_SIZE];
    while (1) {
        ssize_t len = read(fd, buffer, sizeof(buffer));
        if (len < 0) { perror("read"); continue; }

        struct fanotify_event_metadata *metadata;
        for (metadata = (struct fanotify_event_metadata *)buffer;
             FAN_EVENT_OK(metadata, len);
             metadata = FAN_EVENT_NEXT(metadata, len)) {

            const char *mask_type = "unknown";
            if (metadata->mask & FAN_OPEN) mask_type = "opened";
            else if (metadata->mask & FAN_ACCESS) mask_type = "accessed";
            else if (metadata->mask & FAN_CLOSE_WRITE) mask_type = "close_write";
            else if (metadata->mask & FAN_CLOSE_NOWRITE) mask_type = "close_nowrite";
            else if (metadata->mask & FAN_RENAME) mask_type = "renamed";

            char fullpath[PATH_MAX] = "unknown";
            
            // Extract information from the info record (FAN_REPORT_DFID_NAME)
            if (metadata->event_len > FAN_EVENT_METADATA_LEN) {
                struct fanotify_event_info_header *info = 
                    (struct fanotify_event_info_header *)(metadata + 1);
                
                if (info->info_type == FAN_EVENT_INFO_TYPE_DFID_NAME) {
                    struct fanotify_event_info_fid *fid = (struct fanotify_event_info_fid *)info;
                    struct file_handle *handle = (struct file_handle *)fid->handle;
                    
                    char *name = (char *)handle + sizeof(struct file_handle) + handle->handle_bytes;
                    
                    int dir_fd = open_by_handle_at(mnt1, handle, O_RDONLY);
                    if (dir_fd < 0 && mnt2 >= 0) dir_fd = open_by_handle_at(mnt2, handle, O_RDONLY);
                    
                    if (dir_fd >= 0) {
                        char proc_path[32];
                        char dir_path[PATH_MAX] = {0};
                        snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", dir_fd);
                        if (readlink(proc_path, dir_path, sizeof(dir_path)-1) != -1) {
                            snprintf(fullpath, sizeof(fullpath), "%s/%s", dir_path, name);
                        }
                        close(dir_fd);
                    } else {
                        // Fallback if handle fails
                        strncpy(fullpath, name, sizeof(fullpath)-1);
                    }
                }
            } else if (metadata->fd != FAN_NOFD) {
                // Fallback for standard fd-based events if any are mixed in
                char proc_path[32];
                snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", metadata->fd);
                ssize_t path_len = readlink(proc_path, fullpath, sizeof(fullpath) - 1);
                if (path_len != -1) fullpath[path_len] = '\0';
                close(metadata->fd);
            }
            
            printf("%d|%s|%s\n", metadata->pid, mask_type, fullpath);
            fflush(stdout);
        }
    }
    close(fd);
    if (mnt1 >= 0) close(mnt1);
    if (mnt2 >= 0) close(mnt2);
    return 0;
}
