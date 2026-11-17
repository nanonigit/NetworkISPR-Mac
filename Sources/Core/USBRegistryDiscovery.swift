import Foundation
import IOKit

struct USBRegistrySnapshot: Sendable {
    let interfaces: [String: USBHardwareEvidence]
    let warning: String?
}

enum USBRegistryDiscovery {
    /// Read only selected properties. Never read serial numbers, UDIDs, or full registry dictionaries.
    static func snapshot() -> USBRegistrySnapshot {
        var iterator: io_iterator_t = 0
        let result = IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOEthernetInterface"), &iterator)
        guard result == KERN_SUCCESS else {
            return USBRegistrySnapshot(interfaces: [:], warning: Localization.current.format("USB機器情報を列挙できませんでした (IOKit %@)。表示名の候補のみ確認します。", String(result)))
        }
        defer { IOObjectRelease(iterator) }
        var interfaces: [String: USBHardwareEvidence] = [:]
        while true {
            let interface = IOIteratorNext(iterator)
            guard interface != 0 else { break }
            defer { IOObjectRelease(interface) }
            guard let name = property(interface, "BSD Name") as? String,
                  let hardware = usbAncestor(of: interface) else { continue }
            interfaces[name] = hardware
        }
        return USBRegistrySnapshot(interfaces: interfaces, warning: nil)
    }

    private static func usbAncestor(of interface: io_registry_entry_t) -> USBHardwareEvidence? {
        var entry: io_registry_entry_t = 0
        guard IORegistryEntryGetParentEntry(interface, kIOServicePlane, &entry) == KERN_SUCCESS else { return nil }
        defer { IOObjectRelease(entry) }
        // Bound traversal even if drivers expose an unexpectedly deep registry hierarchy.
        for _ in 0..<32 {
            if IOObjectConformsTo(entry, "IOUSBHostDevice") != 0 {
                guard let vendor = property(entry, "idVendor") as? NSNumber,
                      (0...65535).contains(vendor.intValue) else { return nil }
                let product = property(entry, "USB Product Name") as? String
                    ?? property(entry, "kUSBProductString") as? String ?? ""
                return USBHardwareEvidence(vendorID: vendor.uint32Value, productName: product)
            }
            var parent: io_registry_entry_t = 0
            guard IORegistryEntryGetParentEntry(entry, kIOServicePlane, &parent) == KERN_SUCCESS else { return nil }
            IOObjectRelease(entry)
            entry = parent
        }
        return nil
    }

    private static func property(_ entry: io_registry_entry_t, _ key: String) -> CFTypeRef? {
        IORegistryEntryCreateCFProperty(entry, key as CFString, kCFAllocatorDefault, 0)?.takeRetainedValue()
    }
}
