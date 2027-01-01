import Foundation
import IceKit
import NetworkExtension
import OSLog

private let logger = Logger(subsystem: IceIdentifiers.extensionBundleID, category: "Main")

autoreleasepool {
    logger.notice("Starting Ice Network System Extension")
    IceIPCServer.shared.start()
    NEProvider.startSystemExtensionMode()
}

dispatchMain()
