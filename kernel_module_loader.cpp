#include "kernel_module_loader.hpp"
#include "common.h"
#include "variables.h"
#include "data.hpp"
#include <cutils/properties.h>
#include <dirent.h>

#ifdef OF_LOAD_ROM_MODULES
#include <algorithm>
#include <unistd.h>
#include <unordered_set>
#include <android-base/properties.h>
#include <android-base/unique_fd.h>
#include <lz4.h>
#include <zlib.h>
#endif

#ifdef TW_INCLUDE_CRYPTO
#include <android-base/file.h>
#include <android-base/strings.h>
#include <sys/mount.h>

static void ResetProp(const std::string& key, const std::string& value) {
	if (value.empty())
		return;

	std::string cmd = "/system/bin/resetprop " + key + " " + value;
	TWFunc::Exec_Cmd(cmd);
}
#endif

#ifdef TW_LOAD_VENDOR_MODULES
const std::vector<std::string> kernel_modules_requested =
	TWFunc::split_string(EXPAND(TW_LOAD_VENDOR_MODULES), ' ', true);
#else
const std::vector<std::string> kernel_modules_requested;
#endif

#ifdef TW_POST_DECRYPT_MODULES
const std::vector<std::string> post_decrypt_modules_requested =
	TWFunc::split_string(EXPAND(TW_POST_DECRYPT_MODULES), ' ', true);
#else
const std::vector<std::string> post_decrypt_modules_requested;
#endif

static const std::string post_decrypt_stage_dir = "/tmp/post_decrypt_modules";

BOOT_MODE KernelModuleLoader::Get_Boot_Mode() {
	std::string cmdline;
	std::string bootconfig;
	android::base::ReadFileToString("/proc/bootconfig", &bootconfig);
	android::base::ReadFileToString("/proc/cmdline", &cmdline);

	if (cmdline.find("twrpfastboot=1") != std::string::npos &&
		(bootconfig.find("androidboot.force_normal_boot = \"1\"") != std::string::npos ||
		 cmdline.find("androidboot.force_normal_boot=1") != std::string::npos))
		return RECOVERY_FASTBOOT_MODE;
	else if (android::base::GetProperty(TW_FASTBOOT_MODE_PROP, "0") == "1")
		return FASTBOOTD_MODE;

	return RECOVERY_IN_BOOT_MODE;
}

static bool Find_Module_Recursive(const std::string& base_dir,
                                  const std::string& module_name,
                                  std::string& found_path,
                                  int depth = 0) {
	if (depth > 4)
		return false;

	DIR* d = opendir(base_dir.c_str());
	if (!d)
		return false;

	struct dirent* de;
	while ((de = readdir(d)) != nullptr) {
		std::string name = de->d_name;

		if (name == "." || name == "..")
			continue;

		std::string path = base_dir + "/" + name;

		if (de->d_type == DT_REG && name == module_name) {
			found_path = path;
			closedir(d);
			return true;
		}

		if (de->d_type == DT_DIR) {
			if (Find_Module_Recursive(path, module_name, found_path, depth + 1)) {
				closedir(d);
				return true;
			}
		}
	}

	closedir(d);
	return false;
}

bool KernelModuleLoader::Stage_Post_Decrypt_Modules() {
	if (post_decrypt_modules_requested.empty()) {
		LOGINFO("No post-decrypt modules requested\n");
		return true;
	}

	LOGINFO("Staging post-decrypt modules\n");

	TWFunc::Recursive_Mkdir(post_decrypt_stage_dir);

	std::vector<std::string> search_dirs = {
		SYSTEM_DLKM_MODULE_DIR,
		VENDOR_DLKM_MODULE_DIR
	};

	std::string module_list;
	int staged_count = 0;

	for (const auto& mod : post_decrypt_modules_requested) {
		bool found = false;

		for (const auto& dir : search_dirs) {
			std::string src;

			/*
			 * First check the direct path:
			 *   /system_dlkm/lib/modules/module.ko
			 *   /vendor_dlkm/lib/modules/module.ko
			 */
			std::string direct_src = dir + "/" + mod;
			if (TWFunc::Path_Exists(direct_src)) {
				src = direct_src;
			} else {
				/*
				 * Then search one level inside:
				 *   /system_dlkm/lib/modules/<folder>/module.ko
				 *   /vendor_dlkm/lib/modules/<folder>/module.ko
				 *
				 * This catches layouts like:
				 *   /system_dlkm/lib/modules/6.1-gki/module.ko
				 */
				DIR* d = opendir(dir.c_str());
				if (d != nullptr) {
					struct dirent* de;

					while ((de = readdir(d)) != nullptr) {
						std::string name = de->d_name;

						if (name == "." || name == "..")
							continue;

						std::string subdir = dir + "/" + name;
						std::string sub_src = subdir + "/" + mod;

						if (TWFunc::Path_Exists(sub_src)) {
							src = sub_src;
							break;
						}
					}

					closedir(d);
				}
			}

			if (!src.empty()) {
				std::string dst = post_decrypt_stage_dir + "/" + mod;

				if (TWFunc::copy_file(src, dst, 0700, false) == 0) {
					LOGINFO("Staged post-decrypt module: %s -> %s\n", src.c_str(), dst.c_str());
					module_list += mod + "\n";
					staged_count++;
				} else {
					LOGINFO("Failed to stage post-decrypt module: %s\n", src.c_str());
				}

				found = true;
				break;
			}
		}

		if (!found) {
			LOGINFO("Post-decrypt module not found in system_dlkm/vendor_dlkm or first-level subdirs: %s\n", mod.c_str());
		}
	}

	std::string module_file = post_decrypt_stage_dir + "/modules.load.postdecrypt";
	TWFunc::write_to_file(module_file, module_list);

	LOGINFO("Staged %d post-decrypt modules\n", staged_count);
	return true;
}

bool KernelModuleLoader::Load_Post_Decrypt_Modules() {
	if (post_decrypt_modules_requested.empty()) {
		LOGINFO("No post-decrypt modules requested for loading\n");
		property_set("post.decrypt.modules", "true");
		return true;
	}

	std::vector<std::string> loaded_modules;
	std::string kernel_module_file = "/proc/modules";
	if (TWFunc::read_file(kernel_module_file, loaded_modules) < 0)
		LOGINFO("failed to get loaded kernel modules before post-decrypt load\n");

	int modules_loaded = 0;

	for (const auto& mod : post_decrypt_modules_requested) {
		bool already_loaded = false;

		for (auto&& module_line : loaded_modules) {
			auto module = TWFunc::Split_String(module_line, " ")[0];
			if ((module + ".ko") == mod) {
				LOGINFO("Post-decrypt module already loaded: %s\n", mod.c_str());
				already_loaded = true;
				break;
			}
		}

		if (already_loaded)
			continue;

		std::string full_path = post_decrypt_stage_dir + "/" + mod;
		if (!TWFunc::Path_Exists(full_path)) {
			LOGINFO("Post-decrypt staged module missing: %s\n", full_path.c_str());
			continue;
		}

		std::string cmd = "insmod " + full_path;
		LOGINFO("Loading post-decrypt module: %s\n", full_path.c_str());

		int rc = TWFunc::Exec_Cmd(cmd);
		if (rc == 0) {
			LOGINFO("Post-decrypt module loaded: %s\n", mod.c_str());
			modules_loaded++;
		} else {
			LOGINFO("Post-decrypt module failed to load: %s (rc=%d)\n", mod.c_str(), rc);
		}
	}

	LOGINFO("Loaded %d post-decrypt modules\n", modules_loaded);
	property_set("post.decrypt.modules", "true");
	return true;
}

#ifdef OF_LOAD_ROM_MODULES
// Module name as the kernel reports it: no directory, no ".ko", '-' as '_'.
// Takes the first word, so it also accepts a line of /proc/modules.
static std::string Canonical_Module_Name(const std::string& line) {
	std::string name = android::base::Trim(line);
	name = name.substr(0, name.find_first_of(" \t"));
	name.erase(0, name.find_last_of('/') + 1);
	if (android::base::EndsWith(name, ".ko"))
		name.resize(name.size() - 3);
	std::replace(name.begin(), name.end(), '-', '_');
	return name;
}

// Decompresses the concatenated LZ4 (legacy) or gzip vendor ramdisk fragments.
static std::string Inflate_Vendor_Ramdisk(const std::string& in) {
	static const size_t kLz4Block = 8 << 20;
	std::string out;
	size_t pos = 0;
	while (pos + 4 <= in.size()) {
		if (!memcmp(&in[pos], "\x02\x21\x4c\x18", 4)) {
			for (pos += 4; pos + 4 <= in.size();) {
				uint32_t len;
				memcpy(&len, &in[pos], sizeof(len));
				if (len == 0x184c2102)
					break;
				pos += 4;
				if (len == 0 || len > in.size() - pos)
					return out;
				const size_t old = out.size();
				out.resize(old + kLz4Block);
				const int n = LZ4_decompress_safe(&in[pos], &out[old], len, kLz4Block);
				out.resize(old + std::max(n, 0));
				if (n < 0)
					return out;
				pos += len;
			}
		} else if (!memcmp(&in[pos], "\x1f\x8b", 2)) {
			z_stream zs{};
			if (inflateInit2(&zs, 16 + MAX_WBITS) != Z_OK)
				return out;
			zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(&in[pos]));
			zs.avail_in = in.size() - pos;
			int ret = Z_OK;
			while (ret == Z_OK) {
				const size_t old = out.size();
				out.resize(old + (1 << 20));
				zs.next_out = reinterpret_cast<Bytef*>(&out[old]);
				zs.avail_out = 1 << 20;
				ret = inflate(&zs, Z_NO_FLUSH);
				out.resize(old + (1 << 20) - zs.avail_out);
			}
			pos = in.size() - zs.avail_in;
			inflateEnd(&zs);
			if (ret != Z_STREAM_END)
				return out;
		} else {
			break;
		}
	}
	return out;
}

// Returns the last regular file called `name` in concatenated newc cpio archives.
static std::string Find_Cpio_File(const std::string& cpio, const std::string& name) {
	std::string found;
	auto field = [&](size_t pos, int index) {
		return strtoul(cpio.substr(pos + 6 + 8 * index, 8).c_str(), nullptr, 16);
	};
	for (size_t pos = 0; pos + 110 <= cpio.size();) {
		if (cpio.compare(pos, 6, "070701") != 0 && cpio.compare(pos, 6, "070702") != 0) {
			pos = (pos | 3) + 1;  // trailer padding between archives
			continue;
		}
		const size_t mode = field(pos, 1), size = field(pos, 6), name_len = field(pos, 11);
		const size_t data = (pos + 110 + name_len + 3) & ~size_t{3};
		if (name_len == 0 || data > cpio.size() || size > cpio.size() - data)
			break;
		std::string entry = cpio.substr(pos + 110, name_len - 1);
		if (android::base::StartsWith(entry, "./"))
			entry.erase(0, 2);
		if ((mode & S_IFMT) == S_IFREG && entry == name)
			found = cpio.substr(data, size);
		pos = (data + size + 3) & ~size_t{3};
	}
	return found;
}

// Reads the ROM's modules.load.recovery from the vendor_boot ramdisk. The copy in
// the initramfs is absent when the recovery ramdisk replaces it with a dangling
// link to keep the ROM's first-stage init on the normal-boot modules.load.
static std::string Read_Vendor_Boot_Module_List() {
	const std::string path = "/dev/block/by-name/vendor_boot" +
		android::base::GetProperty("ro.boot.slot_suffix", "");
	android::base::unique_fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC));
	uint8_t header[2112];
	if (fd < 0 || !android::base::ReadFully(fd, header, sizeof(header)) ||
	    memcmp(header, "VNDRBOOT", 8) != 0)
		return {};
	auto u32 = [&](size_t offset) {
		uint32_t value;
		memcpy(&value, header + offset, sizeof(value));
		return value;
	};
	const uint32_t page_size = u32(12), ramdisk_size = u32(24), header_size = u32(2096);
	if (page_size == 0 || ramdisk_size == 0 || ramdisk_size > (256u << 20))
		return {};
	std::string ramdisk(ramdisk_size, '\0');
	const off64_t offset = (static_cast<off64_t>(header_size) + page_size - 1) / page_size * page_size;
	if (!android::base::ReadFullyAtOffset(fd, ramdisk.data(), ramdisk.size(), offset))
		return {};
	return Find_Cpio_File(Inflate_Vendor_Ramdisk(ramdisk), "lib/modules/modules.load.recovery");
}

static bool Display_Device_Ready() {
	if (TWFunc::Path_Exists("/dev/graphics/fb0"))
		return true;
	if (!TWFunc::Path_Exists("/dev/dri/card0"))
		return false;
	DIR* d = opendir("/sys/class/drm");
	if (!d)
		return true;
	bool saw_connector = false;
	bool connected = false;
	for (struct dirent* de = readdir(d); de != nullptr; de = readdir(d)) {
		if (!android::base::StartsWith(de->d_name, "card0-"))
			continue;
		std::string status;
		if (!android::base::ReadFileToString(std::string("/sys/class/drm/") + de->d_name + "/status", &status))
			continue;
		saw_connector = true;
		if (android::base::Trim(status) == "connected") {
			connected = true;
			break;
		}
	}
	closedir(d);
	return !saw_connector || connected;
}

// Loads the ROM's recovery module list and TW_LOAD_VENDOR_MODULES from the
// ROM's own module directories. Order, dependencies and blocklist are the ROM's.
static int Load_Rom_Modules(const std::string& kernel_release) {
	const std::string base_dir(VENDOR_BOOT_MODULE_DIR);
	const std::string release_dir = kernel_release.empty() ? base_dir : base_dir + "/" + kernel_release;

	std::string rom_list;
	if (!android::base::ReadFileToString(release_dir + "/modules.load.recovery", &rom_list))
		android::base::ReadFileToString(base_dir + "/modules.load.recovery", &rom_list);
	if (rom_list.empty())
		rom_list = Read_Vendor_Boot_Module_List();
	LOGINFO("The ROM's recovery module list has %zu bytes\n", rom_list.size());
	std::vector<std::string> wanted = android::base::Split(rom_list, "\n");
	wanted.insert(wanted.end(), kernel_modules_requested.begin(), kernel_modules_requested.end());

	// Names that are loaded, or are on the list already
	std::unordered_set<std::string> seen;
	std::vector<std::string> loaded;
	TWFunc::read_file("/proc/modules", loaded);
	for (const auto& line : loaded)
		seen.insert(Canonical_Module_Name(line));
	std::string load_list;
	for (const auto& line : wanted) {
		const std::string name = Canonical_Module_Name(line);
		if (!name.empty() && name[0] != '#' && seen.insert(name).second)
			load_list += name + "\n";
	}
	if (load_list.empty()) {
		LOGINFO("Requested modules are loaded\n");
		return kernel_modules_requested.size();
	}

	// The ramdisk directories come last: they resolve dependencies that
	// first-stage init loaded from vendor_boot.
	std::vector<std::string> paths;
	for (const std::string& dir : {std::string(VENDOR_DLKM_MODULE_DIR), std::string(SYSTEM_DLKM_MODULE_DIR),
	                               release_dir, base_dir}) {
		if (TWFunc::Path_Exists(dir + "/modules.dep") &&
		    std::find(paths.begin(), paths.end(), dir) == paths.end())
			paths.push_back(dir);
	}
	if (paths.empty())
		return 0;

	const std::string list_dir = "/tmp/fox_rom_modules";
	TWFunc::Recursive_Mkdir(list_dir);
	TWFunc::write_to_file(list_dir + "/modules.load.twrp", load_list);
	paths.push_back(list_dir);

	const bool had_display = Display_Device_Ready();
	Modprobe m(paths, "modules.load.twrp", true);
	m.LoadListedModules(false);
	const int modules_loaded = m.GetModuleCount();
	LOGINFO("Loaded %d modules from the ROM's module directories\n", modules_loaded);

	// The display driver can be one of them. Give ueventd and the DRM
	// connector a short time before the GUI starts.
	for (int i = 0; modules_loaded > 0 && !had_display && i < 160 && !Display_Device_Ready(); ++i)
		usleep(25000);
	return modules_loaded;
}
#endif

bool KernelModuleLoader::Load_Vendor_Modules() {
	// check /lib/modules (ramdisk vendor_boot)
	// check /lib/modules/N.N (ramdisk vendor_boot)
	// check /lib/modules/N.N-gki (ramdisk vendor_boot)
	// check /vendor/lib/modules (ramdisk)
	// check /vendor/lib/modules/1.1 (ramdisk prebuilt modules)
	// check /vendor/lib/modules/N.N (vendor mounted)
	// check /vendor/lib/modules/N.N-gki (vendor mounted)
	// check /vendor_dlkm/lib/modules (vendor_dlkm mounted)

	if (android::base::GetBoolProperty(TW_MODULES_MOUNTED_PROP, false))
		return true;
#ifdef OF_LOAD_ROM_MODULES
	// Process_Fstab sets the property later and can call this again before that
	static bool done = false;
	if (done)
		return true;
	done = true;
#endif

	int modules_loaded = 0;
#ifdef TW_INCLUDE_CRYPTO
	std::string vendor_patch;
	std::string system_patch;
	TWPartition* sysroot = PartitionManager.Find_Partition_By_Path("/system_root");
#endif

	LOGINFO("Attempting to load modules\n");
	std::string vendor_base_dir(VENDOR_MODULE_DIR);
	std::string base_dir(VENDOR_BOOT_MODULE_DIR);
	std::string vendor_dlkm_base_dir(VENDOR_DLKM_MODULE_DIR);
	std::vector<std::string> module_dirs;
	std::vector<std::string> vendor_module_dirs;

	TWPartition* ven = PartitionManager.Find_Partition_By_Path("/vendor");
	TWPartition* ven_dlkm = PartitionManager.Find_Partition_By_Path("/vendor_dlkm");
	TWPartition* sys_dlkm = PartitionManager.Find_Partition_By_Path("/system_dlkm");

	vendor_module_dirs.push_back(VENDOR_MODULE_DIR);
	vendor_module_dirs.push_back(vendor_base_dir + "/1.1");

	module_dirs.push_back(base_dir);

	struct utsname uts;
	if (uname(&uts)) {
		LOGERR("Unable to query kernel for version info\n");
	}

	std::string rls(uts.release);
	std::vector<std::string> release = TWFunc::split_string(rls, '.', true);
	int expected_module_count = kernel_modules_requested.size();

	if (release.size() >= 2) {
		module_dirs.push_back(base_dir + "/" + release[0] + "." + release[1]);
#ifndef TW_LOAD_VENDOR_MODULES_EXCLUDE_GKI
		std::string gki = "/" + release[0] + "." + release[1] + "-gki";
		module_dirs.push_back(base_dir + gki);
		vendor_module_dirs.push_back(vendor_base_dir + gki);
#endif
	}

	TWFunc::RunFoxScript("/system/bin/beforemodules.sh", "");

	switch(Get_Boot_Mode()) {
		case RECOVERY_FASTBOOT_MODE:
			/* On bootmode: once, there is not always stock kernel
			 * so try only with twrp prebuilt modules.
			 */
			for (auto&& module_dir : vendor_module_dirs) {
				modules_loaded += Try_And_Load_Modules(module_dir, false);
				if (modules_loaded >= expected_module_count)
					goto stage_only_exit;
			}
			break;

		case FASTBOOTD_MODE:
		case RECOVERY_IN_BOOT_MODE:
#ifdef TW_LOAD_VENDOR_BOOT_MODULES
			for (auto&& module_dir : module_dirs) {
				modules_loaded += Try_And_Load_Modules(module_dir, false);
				if (modules_loaded >= expected_module_count)
					goto stage_only_exit;
			}
#endif
			/* In both mode vendor_boot or vendor modules are used
			 * Because Ramdisk is flashed in both.
			 */
			break;
	}

#ifdef TW_LOAD_PREBUILT_MODULES_AT_FIRST
	for (auto&& module_dir : vendor_module_dirs) {
		modules_loaded += Try_And_Load_Modules(module_dir, true);
		if (modules_loaded >= expected_module_count)
			goto stage_only_exit;
	}
#endif

	if (ven) {
		LOGINFO("Checking mounted /vendor\n");
		ven->Mount(true);
	}

#ifdef TW_INCLUDE_CRYPTO
	LOGINFO("Beginning override security patch...\n");

	vendor_patch = TWFunc::Partition_Property_Get("ro.vendor.build.security_patch", PartitionManager, "/vendor", "build.prop");

	if (!vendor_patch.empty()) {
		ResetProp("ro.vendor.build.security_patch", vendor_patch);
	}

	if (sysroot) {
		sysroot->Mount(true);
	} else {
		TWFunc::Recursive_Mkdir("/system_root");
		mount("/system", "/system_root", "", MS_BIND, NULL);
	}

	system_patch = TWFunc::Partition_Property_Get("ro.build.version.security_patch", PartitionManager, "/system_root", "build.prop");

	if (!system_patch.empty()) {
		ResetProp("ro.build.version.security_patch", system_patch);
	}

	LOGINFO("Ending override security patch...\n");
#endif

	if (ven_dlkm) {
		LOGINFO("Checking mounted /vendor_dlkm\n");
		ven_dlkm->Mount(true);
	}

#ifdef TW_POST_DECRYPT_MODULES
	if (sys_dlkm) {
		LOGINFO("Checking mounted /system_dlkm for post-decrypt staging\n");
		sys_dlkm->Mount(true);
	}
	Stage_Post_Decrypt_Modules();
#endif

#ifdef OF_LOAD_ROM_MODULES
	if (sys_dlkm)
		sys_dlkm->Mount(true);
	modules_loaded += Load_Rom_Modules(rls);
#else
	for (auto&& module_dir : vendor_module_dirs) {
		modules_loaded += Try_And_Load_Modules(module_dir, true);
		if (modules_loaded >= expected_module_count)
			goto exit;
	}

	modules_loaded += Try_And_Load_Modules(vendor_dlkm_base_dir, true);
	if (modules_loaded >= expected_module_count)
		goto exit;
#endif

	goto exit;

stage_only_exit:
#ifdef TW_POST_DECRYPT_MODULES
	if (ven_dlkm) {
		LOGINFO("Checking mounted /vendor_dlkm for post-decrypt staging\n");
		ven_dlkm->Mount(true);
	}
	if (sys_dlkm) {
		LOGINFO("Checking mounted /system_dlkm for post-decrypt staging\n");
		sys_dlkm->Mount(true);
	}
	Stage_Post_Decrypt_Modules();
#endif

exit:
	if (ven)
		ven->UnMount(false);
	if (ven_dlkm)
		ven_dlkm->UnMount(false, MNT_DETACH);
	if (sys_dlkm)
		sys_dlkm->UnMount(false, MNT_DETACH);

#ifdef TW_INCLUDE_CRYPTO
	if (sysroot)
		sysroot->UnMount(false);
#endif

	if (modules_loaded == 0)
		DataManager::SetValue("of_request_switch_control_mode", "1");

#ifdef OF_LOAD_ROM_MODULES
	// The backlight driver can be one of the modules loaded above.
	// Process_Fstab sets the property after it unmounts the ROM's /vendor.
	if (!DataManager::GetIntValue("tw_has_brightnesss_file"))
		DataManager::SetBrightnessDefaults();
#else
	android::base::SetProperty(TW_MODULES_MOUNTED_PROP, "true");
#endif

	return true;
}

int KernelModuleLoader::Try_And_Load_Modules(std::string module_dir, bool vendor_is_mounted) {
	LOGINFO("Checking directory: %s\n", module_dir.c_str());
	int modules_loaded = 0;
	std::string dest_module_dir = "/tmp" + module_dir;
	TWFunc::Recursive_Mkdir(dest_module_dir);
	Copy_Modules_To_Tmpfs(module_dir);
	if (!Write_Module_List(dest_module_dir))
		return kernel_modules_requested.size();
	if (!vendor_is_mounted && module_dir == "/vendor/lib/modules") {
		module_dir = "/lib/modules";
	}
	LOGINFO("mounting %s on %s\n", dest_module_dir.c_str(), module_dir.c_str());
	if (mount(dest_module_dir.c_str(), module_dir.c_str(), "", MS_BIND, NULL) == 0) {
		Modprobe m({module_dir}, "modules.load.twrp", false);
		m.LoadListedModules(false);
		modules_loaded = m.GetModuleCount();
		PartitionManager.UnMount_By_Path(module_dir.c_str(), false, MNT_DETACH);
		LOGINFO("Modules Loaded: %d\n", modules_loaded);
	}
	LOGINFO("Loaded %d modules from %s\n", modules_loaded, module_dir.c_str());
	return modules_loaded;
}

std::vector<std::string> KernelModuleLoader::Skip_Loaded_Kernel_Modules() {
	std::vector<std::string> kernel_modules = kernel_modules_requested;
	std::vector<std::string> loaded_modules;
	std::string kernel_module_file = "/proc/modules";
	if (TWFunc::read_file(kernel_module_file, loaded_modules) < 0)
		LOGINFO("failed to get loaded kernel modules\n");
	LOGINFO("number of modules loaded by init: %zu\n", loaded_modules.size());
	if (loaded_modules.size() == 0)
		return kernel_modules;
	for (auto&& module_line : loaded_modules) {
		auto module = TWFunc::Split_String(module_line, " ")[0];
		std::string full_module_name = module + ".ko";
		auto found = std::find(kernel_modules.begin(), kernel_modules.end(), full_module_name);
		if (found != kernel_modules.end()) {
			LOGINFO("found module to dedupe: %s\n", (*found).c_str());
			kernel_modules.erase(found);
		}
	}
	return kernel_modules;
}

bool KernelModuleLoader::Write_Module_List(std::string module_dir) {
	DIR* d;
	struct dirent* de;
	std::vector<std::string> kernel_modules;
	d = opendir(module_dir.c_str());
	auto deduped_modules = Skip_Loaded_Kernel_Modules();
	if (deduped_modules.size() == 0) {
		LOGINFO("Requested modules are loaded\n");
		return false;
	}
	if (d != nullptr) {
		while ((de = readdir(d)) != nullptr) {
			std::string kernel_module = de->d_name;
			if (de->d_type == DT_REG) {
				if (android::base::EndsWith(kernel_module, ".ko")) {
					for (auto&& requested : kernel_modules_requested) {
						if (kernel_module == requested) {
							kernel_modules.push_back(kernel_module);
							continue;
						}
					}
					continue;
				}
			}
		}
		std::string module_file = module_dir + "/modules.load.twrp";
		std::string module_list;
		for (const auto& mod : kernel_modules) {
			module_list += mod + "\n";
		}
		TWFunc::write_to_file(module_file, module_list);
		closedir(d);
	}
	return true;
}

bool KernelModuleLoader::Copy_Modules_To_Tmpfs(std::string module_dir) {
	std::string ramdisk_dir = "/tmp" + module_dir;
	DIR* d;
	struct dirent* de;
	d = opendir(module_dir.c_str());
	if (d != nullptr) {
		while ((de = readdir(d)) != nullptr) {
			std::string kernel_module = de->d_name;
			if (de->d_type == DT_REG) {
				std::string src = module_dir + "/" + de->d_name;
				std::string dest = ramdisk_dir + "/" + de->d_name;
				if (TWFunc::copy_file(src, dest, 0700, false) != 0) {
					return false;
				}
			}
		}
		closedir(d);
	} else {
		LOGINFO("Unable to open module directory: %s. Skipping\n", module_dir.c_str());
		return false;
	}
	return true;
}
