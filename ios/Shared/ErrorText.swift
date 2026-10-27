import Foundation

/// Text for showing `error` to the user. Core errors carry a readable message, whereas their
/// generated `localizedDescription` is a debug dump of the enum case.
func userFacingMessage(_ error: Error) -> String {
    guard let coreError = error as? LanVpnError else {
        return error.localizedDescription
    }
    let message: String
    switch coreError {
    case .Io(let text),
         .InvalidArgument(let text),
         .NotFound(let text),
         .InvalidState(let text),
         .Pairing(let text),
         .Rejected(let text),
         .Timeout(let text),
         .Cancelled(let text):
        message = text
    }
    // Core messages start in lower case ("the operation timed out").
    return message.prefix(1).uppercased() + String(message.dropFirst())
}
