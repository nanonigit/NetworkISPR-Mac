import Foundation
import CryptoKit
import Security
@testable import NetworkISPRCore
let stage=CommandLine.arguments[1]
guard let id=UUID(uuidString:CommandLine.arguments[2]),
      KeychainSecretStore(service:"com.nanonigit.NetworkISPRMac.externalMCP").service=="com.nanonigit.NetworkISPRMac.Verification.com.nanonigit.NetworkISPRMac.externalMCP" else {exit(2)}
var server=ExternalMCPServerConfig(id:id.uuidString,name:"A2",command:"/usr/bin/true")
server.hasLaunchSettings=true
if stage=="remove" {
 try MCPLaunchSettings.remove(for:server)
 if (try? MCPLaunchSettings.load(for:server)) != nil {exit(3)}
 let account=SHA256.hash(data:Data((server.id+"\n"+server.command).utf8)).map{String(format:"%02x",$0)}.joined()
 let q:[String:Any]=[kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:KeychainSecretStore(service:"com.nanonigit.NetworkISPRMac.externalMCP").service,kSecAttrAccount as String:account]
 let status=SecItemCopyMatching(q as CFDictionary,nil);print(status);guard status==errSecItemNotFound else {exit(6)}
} else if stage=="read" {
 let item=try MCPLaunchSettings.load(for:server)
 guard let data=item.environment["FIXTURE"] else {exit(4)}
 print(SHA256.hash(data:Data(data.utf8)).map{String(format:"%02x",$0)}.joined())
} else if stage=="write",let value=readLine(),value.count==64 {
 try MCPLaunchSettings(arguments:[],environment:["FIXTURE":value]).save(for:server)
 print("saved")
} else {exit(5)}
