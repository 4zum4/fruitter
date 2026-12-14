// lib: , url: package:fruitter_sample/main.dart

// class id: 1000, size: 0x8
class UserProfile {

  static UserProfile fromJson(/* No info */) async {
    // ** addr: 0x1000, size: 0x40
    // 0x1000: EnterFrame
    //     0x1004: stp fp, lr, [SP, #-0x10]!
    // 0x1008: r0 = "user_id"
    //     0x100c: ldr x0, [PP, #0x20]  ; [pp+0x20] "user_id"
    // 0x1010: r1 = []()
    //     0x1014: bl #0x2000  ; Map::[]
    // 0x1018: StoreField: r2->field_8 = r0
    //     0x101c: str x0, [x2, #0x8]
    // 0x1020: r0 = "display_name"
    //     0x1024: ldr x0, [PP, #0x28]  ; [pp+0x28] "display_name"
    // 0x1028: r1 = []()
    //     0x102c: bl #0x2000  ; Map::[]
    // 0x1030: StoreField: r2->field_10 = r0
    //     0x1034: str x0, [x2, #0x10]
    // 0x1038: ret
  }

  static Map toJson(/* No info */) async {
    // ** addr: 0x1100, size: 0x30
    // 0x1100: EnterFrame
    //     0x1104: stp fp, lr, [SP, #-0x10]!
    // 0x1108: LoadField: r0 = r2->field_8
    //     0x110c: ldr x0, [x2, #0x8]
    // 0x1110: r1 = "user_id"
    //     0x1114: ldr x1, [PP, #0x20]  ; [pp+0x20] "user_id"
    // 0x1118: r0 = []=()
    //     0x111c: bl #0x2004  ; Map::[]=
    // 0x1120: LoadField: r0 = r2->field_10
    //     0x1124: ldr x0, [x2, #0x10]
    // 0x1128: r1 = "display_name"
    //     0x112c: ldr x1, [PP, #0x28]  ; [pp+0x28] "display_name"
    // 0x1130: r0 = []=()
    //     0x1134: bl #0x2004  ; Map::[]=
    // 0x1138: ret
  }
}

// class id: 1001, size: 0x8
class ProfileApi {

  static Future<String> fetchProfile(/* No info */) async {
    // ** addr: 0x1200, size: 0x40
    // 0x1200: EnterFrame
    //     0x1204: stp fp, lr, [SP, #-0x10]!
    // 0x1208: r0 = "com.fruitter.test/bridge"
    //     0x120c: add x0, PP, #0x2, lsl #12  ; [pp+0x20] "com.fruitter.test/bridge"
    // 0x1210: r1 = "getProfile"
    //     0x1214: ldr x1, [PP, #0x30]  ; [pp+0x30] "getProfile"
    // 0x1218: r4 = const [0x1, 0x2, 0x2, 0x2, null]
    //     0x121c: ldr x4, [PP, #0x60]  ; [pp+0x60] List(5) [0x1, 0x2, 0x2, 0x2, Null]
    // 0x1220: r0 = invokeMethod()
    //     0x1224: bl #0x140e98c  ; [package:flutter/src/services/platform_channel.dart] MethodChannel::invokeMethod
    // 0x1228: ret
  }

  static Future<String> fetchEndpoint(/* No info */) async {
    // ** addr: 0x1300, size: 0x20
    // 0x1300: EnterFrame
    //     0x1304: stp fp, lr, [SP, #-0x10]!
    // 0x1308: r0 = "https://api.fruitter.test/v1/profile"
    //     0x130c: ldr x0, [PP, #0x38]  ; [pp+0x38] "https://api.fruitter.test/v1/profile"
    // 0x1310: ret
  }
}

