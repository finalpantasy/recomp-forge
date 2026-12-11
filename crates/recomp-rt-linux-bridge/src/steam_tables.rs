// Generated from the public Steamworks SDK interface headers (v1.59 layout); regenerate, do not edit.
use crate::steam_if::{Iface, M};

pub static ISTEAMUSER: Iface = Iface {
    class: "ISteamUser",
    version: "SteamUser023",
    methods: &[
        M {
            name: "GetHSteamUser",
            flat: "GetHSteamUser",
            msvc: 0,
            sig: "",
            ret: 'i',
        }, // 0
        M {
            name: "BLoggedOn",
            flat: "BLoggedOn",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 1
        M {
            name: "GetSteamID",
            flat: "GetSteamID",
            msvc: 2,
            sig: "",
            ret: 'S',
        }, // 2
        M {
            name: "InitiateGameConnection_DEPRECATED",
            flat: "InitiateGameConnection_DEPRECATED",
            msvc: 3,
            sig: "piliib",
            ret: 'i',
        }, // 3
        M {
            name: "TerminateGameConnection_DEPRECATED",
            flat: "TerminateGameConnection_DEPRECATED",
            msvc: 4,
            sig: "ii",
            ret: 'v',
        }, // 4
        M {
            name: "TrackAppUsageEvent",
            flat: "TrackAppUsageEvent",
            msvc: 5,
            sig: "lip",
            ret: 'v',
        }, // 5
        M {
            name: "GetUserDataFolder",
            flat: "GetUserDataFolder",
            msvc: 6,
            sig: "pi",
            ret: 'b',
        }, // 6
        M {
            name: "StartVoiceRecording",
            flat: "StartVoiceRecording",
            msvc: 7,
            sig: "",
            ret: 'v',
        }, // 7
        M {
            name: "StopVoiceRecording",
            flat: "StopVoiceRecording",
            msvc: 8,
            sig: "",
            ret: 'v',
        }, // 8
        M {
            name: "GetAvailableVoice",
            flat: "GetAvailableVoice",
            msvc: 9,
            sig: "ppi",
            ret: 'i',
        }, // 9
        M {
            name: "GetVoice",
            flat: "GetVoice",
            msvc: 10,
            sig: "bpipbpipi",
            ret: 'i',
        }, // 10
        M {
            name: "DecompressVoice",
            flat: "DecompressVoice",
            msvc: 11,
            sig: "pipipi",
            ret: 'i',
        }, // 11
        M {
            name: "GetVoiceOptimalSampleRate",
            flat: "GetVoiceOptimalSampleRate",
            msvc: 12,
            sig: "",
            ret: 'i',
        }, // 12
        M {
            name: "GetAuthSessionTicket",
            flat: "GetAuthSessionTicket",
            msvc: 13,
            sig: "pipp",
            ret: 'i',
        }, // 13
        M {
            name: "GetAuthTicketForWebApi",
            flat: "GetAuthTicketForWebApi",
            msvc: 14,
            sig: "p",
            ret: 'i',
        }, // 14
        M {
            name: "BeginAuthSession",
            flat: "BeginAuthSession",
            msvc: 15,
            sig: "pil",
            ret: 'i',
        }, // 15
        M {
            name: "EndAuthSession",
            flat: "EndAuthSession",
            msvc: 16,
            sig: "l",
            ret: 'v',
        }, // 16
        M {
            name: "CancelAuthTicket",
            flat: "CancelAuthTicket",
            msvc: 17,
            sig: "i",
            ret: 'v',
        }, // 17
        M {
            name: "UserHasLicenseForApp",
            flat: "UserHasLicenseForApp",
            msvc: 18,
            sig: "li",
            ret: 'i',
        }, // 18
        M {
            name: "BIsBehindNAT",
            flat: "BIsBehindNAT",
            msvc: 19,
            sig: "",
            ret: 'b',
        }, // 19
        M {
            name: "AdvertiseGame",
            flat: "AdvertiseGame",
            msvc: 20,
            sig: "lii",
            ret: 'v',
        }, // 20
        M {
            name: "RequestEncryptedAppTicket",
            flat: "RequestEncryptedAppTicket",
            msvc: 21,
            sig: "pi",
            ret: 'l',
        }, // 21
        M {
            name: "GetEncryptedAppTicket",
            flat: "GetEncryptedAppTicket",
            msvc: 22,
            sig: "pip",
            ret: 'b',
        }, // 22
        M {
            name: "GetGameBadgeLevel",
            flat: "GetGameBadgeLevel",
            msvc: 23,
            sig: "ib",
            ret: 'i',
        }, // 23
        M {
            name: "GetPlayerSteamLevel",
            flat: "GetPlayerSteamLevel",
            msvc: 24,
            sig: "",
            ret: 'i',
        }, // 24
        M {
            name: "RequestStoreAuthURL",
            flat: "RequestStoreAuthURL",
            msvc: 25,
            sig: "p",
            ret: 'l',
        }, // 25
        M {
            name: "BIsPhoneVerified",
            flat: "BIsPhoneVerified",
            msvc: 26,
            sig: "",
            ret: 'b',
        }, // 26
        M {
            name: "BIsTwoFactorEnabled",
            flat: "BIsTwoFactorEnabled",
            msvc: 27,
            sig: "",
            ret: 'b',
        }, // 27
        M {
            name: "BIsPhoneIdentifying",
            flat: "BIsPhoneIdentifying",
            msvc: 28,
            sig: "",
            ret: 'b',
        }, // 28
        M {
            name: "BIsPhoneRequiringVerification",
            flat: "BIsPhoneRequiringVerification",
            msvc: 29,
            sig: "",
            ret: 'b',
        }, // 29
        M {
            name: "GetMarketEligibility",
            flat: "GetMarketEligibility",
            msvc: 30,
            sig: "",
            ret: 'l',
        }, // 30
        M {
            name: "GetDurationControl",
            flat: "GetDurationControl",
            msvc: 31,
            sig: "",
            ret: 'l',
        }, // 31
        M {
            name: "BSetDurationControlOnlineState",
            flat: "BSetDurationControlOnlineState",
            msvc: 32,
            sig: "i",
            ret: 'b',
        }, // 32
    ],
};

pub static ISTEAMUTILS: Iface = Iface {
    class: "ISteamUtils",
    version: "SteamUtils010",
    methods: &[
        M {
            name: "GetSecondsSinceAppActive",
            flat: "GetSecondsSinceAppActive",
            msvc: 0,
            sig: "",
            ret: 'i',
        }, // 0
        M {
            name: "GetSecondsSinceComputerActive",
            flat: "GetSecondsSinceComputerActive",
            msvc: 1,
            sig: "",
            ret: 'i',
        }, // 1
        M {
            name: "GetConnectedUniverse",
            flat: "GetConnectedUniverse",
            msvc: 2,
            sig: "",
            ret: 'i',
        }, // 2
        M {
            name: "GetServerRealTime",
            flat: "GetServerRealTime",
            msvc: 3,
            sig: "",
            ret: 'i',
        }, // 3
        M {
            name: "GetIPCountry",
            flat: "GetIPCountry",
            msvc: 4,
            sig: "",
            ret: 'c',
        }, // 4
        M {
            name: "GetImageSize",
            flat: "GetImageSize",
            msvc: 5,
            sig: "ipp",
            ret: 'b',
        }, // 5
        M {
            name: "GetImageRGBA",
            flat: "GetImageRGBA",
            msvc: 6,
            sig: "ipi",
            ret: 'b',
        }, // 6
        M {
            name: "GetCSERIPPort",
            flat: "GetCSERIPPort",
            msvc: 7,
            sig: "pp",
            ret: 'b',
        }, // 7
        M {
            name: "GetCurrentBatteryPower",
            flat: "GetCurrentBatteryPower",
            msvc: 8,
            sig: "",
            ret: 'i',
        }, // 8
        M {
            name: "GetAppID",
            flat: "GetAppID",
            msvc: 9,
            sig: "",
            ret: 'i',
        }, // 9
        M {
            name: "SetOverlayNotificationPosition",
            flat: "SetOverlayNotificationPosition",
            msvc: 10,
            sig: "i",
            ret: 'v',
        }, // 10
        M {
            name: "IsAPICallCompleted",
            flat: "IsAPICallCompleted",
            msvc: 11,
            sig: "lp",
            ret: 'b',
        }, // 11
        M {
            name: "GetAPICallFailureReason",
            flat: "GetAPICallFailureReason",
            msvc: 12,
            sig: "l",
            ret: 'i',
        }, // 12
        M {
            name: "GetAPICallResult",
            flat: "GetAPICallResult",
            msvc: 13,
            sig: "lpiip",
            ret: 'b',
        }, // 13
        M {
            name: "RunFrame",
            flat: "RunFrame",
            msvc: 14,
            sig: "",
            ret: 'v',
        }, // 14
        M {
            name: "GetIPCCallCount",
            flat: "GetIPCCallCount",
            msvc: 15,
            sig: "",
            ret: 'i',
        }, // 15
        M {
            name: "SetWarningMessageHook",
            flat: "SetWarningMessageHook",
            msvc: 16,
            sig: "h",
            ret: 'v',
        }, // 16
        M {
            name: "IsOverlayEnabled",
            flat: "IsOverlayEnabled",
            msvc: 17,
            sig: "",
            ret: 'b',
        }, // 17
        M {
            name: "BOverlayNeedsPresent",
            flat: "BOverlayNeedsPresent",
            msvc: 18,
            sig: "",
            ret: 'b',
        }, // 18
        M {
            name: "CheckFileSignature",
            flat: "CheckFileSignature",
            msvc: 19,
            sig: "p",
            ret: 'l',
        }, // 19
        M {
            name: "ShowGamepadTextInput",
            flat: "ShowGamepadTextInput",
            msvc: 20,
            sig: "iipip",
            ret: 'b',
        }, // 20
        M {
            name: "GetEnteredGamepadTextLength",
            flat: "GetEnteredGamepadTextLength",
            msvc: 21,
            sig: "",
            ret: 'i',
        }, // 21
        M {
            name: "GetEnteredGamepadTextInput",
            flat: "GetEnteredGamepadTextInput",
            msvc: 22,
            sig: "pi",
            ret: 'b',
        }, // 22
        M {
            name: "GetSteamUILanguage",
            flat: "GetSteamUILanguage",
            msvc: 23,
            sig: "",
            ret: 'c',
        }, // 23
        M {
            name: "IsSteamRunningInVR",
            flat: "IsSteamRunningInVR",
            msvc: 24,
            sig: "",
            ret: 'b',
        }, // 24
        M {
            name: "SetOverlayNotificationInset",
            flat: "SetOverlayNotificationInset",
            msvc: 25,
            sig: "ii",
            ret: 'v',
        }, // 25
        M {
            name: "IsSteamInBigPictureMode",
            flat: "IsSteamInBigPictureMode",
            msvc: 26,
            sig: "",
            ret: 'b',
        }, // 26
        M {
            name: "StartVRDashboard",
            flat: "StartVRDashboard",
            msvc: 27,
            sig: "",
            ret: 'v',
        }, // 27
        M {
            name: "IsVRHeadsetStreamingEnabled",
            flat: "IsVRHeadsetStreamingEnabled",
            msvc: 28,
            sig: "",
            ret: 'b',
        }, // 28
        M {
            name: "SetVRHeadsetStreamingEnabled",
            flat: "SetVRHeadsetStreamingEnabled",
            msvc: 29,
            sig: "b",
            ret: 'v',
        }, // 29
        M {
            name: "IsSteamChinaLauncher",
            flat: "IsSteamChinaLauncher",
            msvc: 30,
            sig: "",
            ret: 'b',
        }, // 30
        M {
            name: "InitFilterText",
            flat: "InitFilterText",
            msvc: 31,
            sig: "i",
            ret: 'b',
        }, // 31
        M {
            name: "FilterText",
            flat: "FilterText",
            msvc: 32,
            sig: "ilppi",
            ret: 'i',
        }, // 32
        M {
            name: "GetIPv6ConnectivityState",
            flat: "GetIPv6ConnectivityState",
            msvc: 33,
            sig: "i",
            ret: 'i',
        }, // 33
        M {
            name: "IsSteamRunningOnSteamDeck",
            flat: "IsSteamRunningOnSteamDeck",
            msvc: 34,
            sig: "",
            ret: 'b',
        }, // 34
        M {
            name: "ShowFloatingGamepadTextInput",
            flat: "ShowFloatingGamepadTextInput",
            msvc: 35,
            sig: "iiiii",
            ret: 'b',
        }, // 35
        M {
            name: "SetGameLauncherMode",
            flat: "SetGameLauncherMode",
            msvc: 36,
            sig: "b",
            ret: 'v',
        }, // 36
        M {
            name: "DismissFloatingGamepadTextInput",
            flat: "DismissFloatingGamepadTextInput",
            msvc: 37,
            sig: "",
            ret: 'b',
        }, // 37
        M {
            name: "DismissGamepadTextInput",
            flat: "DismissGamepadTextInput",
            msvc: 38,
            sig: "",
            ret: 'b',
        }, // 38
    ],
};

pub static ISTEAMFRIENDS: Iface = Iface {
    class: "ISteamFriends",
    version: "SteamFriends017",
    methods: &[
        M {
            name: "GetPersonaName",
            flat: "GetPersonaName",
            msvc: 0,
            sig: "",
            ret: 'c',
        }, // 0
        M {
            name: "SetPersonaName",
            flat: "SetPersonaName",
            msvc: 1,
            sig: "p",
            ret: 'l',
        }, // 1
        M {
            name: "GetPersonaState",
            flat: "GetPersonaState",
            msvc: 2,
            sig: "",
            ret: 'i',
        }, // 2
        M {
            name: "GetFriendCount",
            flat: "GetFriendCount",
            msvc: 3,
            sig: "i",
            ret: 'i',
        }, // 3
        M {
            name: "GetFriendByIndex",
            flat: "GetFriendByIndex",
            msvc: 4,
            sig: "ii",
            ret: 'S',
        }, // 4
        M {
            name: "GetFriendRelationship",
            flat: "GetFriendRelationship",
            msvc: 5,
            sig: "l",
            ret: 'i',
        }, // 5
        M {
            name: "GetFriendPersonaState",
            flat: "GetFriendPersonaState",
            msvc: 6,
            sig: "l",
            ret: 'i',
        }, // 6
        M {
            name: "GetFriendPersonaName",
            flat: "GetFriendPersonaName",
            msvc: 7,
            sig: "l",
            ret: 'c',
        }, // 7
        M {
            name: "GetFriendGamePlayed",
            flat: "GetFriendGamePlayed",
            msvc: 8,
            sig: "lp",
            ret: 'b',
        }, // 8
        M {
            name: "GetFriendPersonaNameHistory",
            flat: "GetFriendPersonaNameHistory",
            msvc: 9,
            sig: "li",
            ret: 'c',
        }, // 9
        M {
            name: "GetFriendSteamLevel",
            flat: "GetFriendSteamLevel",
            msvc: 10,
            sig: "l",
            ret: 'i',
        }, // 10
        M {
            name: "GetPlayerNickname",
            flat: "GetPlayerNickname",
            msvc: 11,
            sig: "l",
            ret: 'c',
        }, // 11
        M {
            name: "GetFriendsGroupCount",
            flat: "GetFriendsGroupCount",
            msvc: 12,
            sig: "",
            ret: 'i',
        }, // 12
        M {
            name: "GetFriendsGroupIDByIndex",
            flat: "GetFriendsGroupIDByIndex",
            msvc: 13,
            sig: "i",
            ret: 'i',
        }, // 13
        M {
            name: "GetFriendsGroupName",
            flat: "GetFriendsGroupName",
            msvc: 14,
            sig: "i",
            ret: 'c',
        }, // 14
        M {
            name: "GetFriendsGroupMembersCount",
            flat: "GetFriendsGroupMembersCount",
            msvc: 15,
            sig: "i",
            ret: 'i',
        }, // 15
        M {
            name: "GetFriendsGroupMembersList",
            flat: "GetFriendsGroupMembersList",
            msvc: 16,
            sig: "ipi",
            ret: 'v',
        }, // 16
        M {
            name: "HasFriend",
            flat: "HasFriend",
            msvc: 17,
            sig: "li",
            ret: 'b',
        }, // 17
        M {
            name: "GetClanCount",
            flat: "GetClanCount",
            msvc: 18,
            sig: "",
            ret: 'i',
        }, // 18
        M {
            name: "GetClanByIndex",
            flat: "GetClanByIndex",
            msvc: 19,
            sig: "i",
            ret: 'S',
        }, // 19
        M {
            name: "GetClanName",
            flat: "GetClanName",
            msvc: 20,
            sig: "l",
            ret: 'c',
        }, // 20
        M {
            name: "GetClanTag",
            flat: "GetClanTag",
            msvc: 21,
            sig: "l",
            ret: 'c',
        }, // 21
        M {
            name: "GetClanActivityCounts",
            flat: "GetClanActivityCounts",
            msvc: 22,
            sig: "lppp",
            ret: 'b',
        }, // 22
        M {
            name: "DownloadClanActivityCounts",
            flat: "DownloadClanActivityCounts",
            msvc: 23,
            sig: "pi",
            ret: 'l',
        }, // 23
        M {
            name: "GetFriendCountFromSource",
            flat: "GetFriendCountFromSource",
            msvc: 24,
            sig: "l",
            ret: 'i',
        }, // 24
        M {
            name: "GetFriendFromSourceByIndex",
            flat: "GetFriendFromSourceByIndex",
            msvc: 25,
            sig: "li",
            ret: 'S',
        }, // 25
        M {
            name: "IsUserInSource",
            flat: "IsUserInSource",
            msvc: 26,
            sig: "ll",
            ret: 'b',
        }, // 26
        M {
            name: "SetInGameVoiceSpeaking",
            flat: "SetInGameVoiceSpeaking",
            msvc: 27,
            sig: "lb",
            ret: 'v',
        }, // 27
        M {
            name: "ActivateGameOverlay",
            flat: "ActivateGameOverlay",
            msvc: 28,
            sig: "p",
            ret: 'v',
        }, // 28
        M {
            name: "ActivateGameOverlayToUser",
            flat: "ActivateGameOverlayToUser",
            msvc: 29,
            sig: "pl",
            ret: 'v',
        }, // 29
        M {
            name: "ActivateGameOverlayToWebPage",
            flat: "ActivateGameOverlayToWebPage",
            msvc: 30,
            sig: "pi",
            ret: 'v',
        }, // 30
        M {
            name: "ActivateGameOverlayToStore",
            flat: "ActivateGameOverlayToStore",
            msvc: 31,
            sig: "ii",
            ret: 'v',
        }, // 31
        M {
            name: "SetPlayedWith",
            flat: "SetPlayedWith",
            msvc: 32,
            sig: "l",
            ret: 'v',
        }, // 32
        M {
            name: "ActivateGameOverlayInviteDialog",
            flat: "ActivateGameOverlayInviteDialog",
            msvc: 33,
            sig: "l",
            ret: 'v',
        }, // 33
        M {
            name: "GetSmallFriendAvatar",
            flat: "GetSmallFriendAvatar",
            msvc: 34,
            sig: "l",
            ret: 'i',
        }, // 34
        M {
            name: "GetMediumFriendAvatar",
            flat: "GetMediumFriendAvatar",
            msvc: 35,
            sig: "l",
            ret: 'i',
        }, // 35
        M {
            name: "GetLargeFriendAvatar",
            flat: "GetLargeFriendAvatar",
            msvc: 36,
            sig: "l",
            ret: 'i',
        }, // 36
        M {
            name: "RequestUserInformation",
            flat: "RequestUserInformation",
            msvc: 37,
            sig: "lb",
            ret: 'b',
        }, // 37
        M {
            name: "RequestClanOfficerList",
            flat: "RequestClanOfficerList",
            msvc: 38,
            sig: "l",
            ret: 'l',
        }, // 38
        M {
            name: "GetClanOwner",
            flat: "GetClanOwner",
            msvc: 39,
            sig: "l",
            ret: 'S',
        }, // 39
        M {
            name: "GetClanOfficerCount",
            flat: "GetClanOfficerCount",
            msvc: 40,
            sig: "l",
            ret: 'i',
        }, // 40
        M {
            name: "GetClanOfficerByIndex",
            flat: "GetClanOfficerByIndex",
            msvc: 41,
            sig: "li",
            ret: 'S',
        }, // 41
        M {
            name: "GetUserRestrictions",
            flat: "GetUserRestrictions",
            msvc: 42,
            sig: "",
            ret: 'i',
        }, // 42
        M {
            name: "SetRichPresence",
            flat: "SetRichPresence",
            msvc: 43,
            sig: "pp",
            ret: 'b',
        }, // 43
        M {
            name: "ClearRichPresence",
            flat: "ClearRichPresence",
            msvc: 44,
            sig: "",
            ret: 'v',
        }, // 44
        M {
            name: "GetFriendRichPresence",
            flat: "GetFriendRichPresence",
            msvc: 45,
            sig: "lp",
            ret: 'c',
        }, // 45
        M {
            name: "GetFriendRichPresenceKeyCount",
            flat: "GetFriendRichPresenceKeyCount",
            msvc: 46,
            sig: "l",
            ret: 'i',
        }, // 46
        M {
            name: "GetFriendRichPresenceKeyByIndex",
            flat: "GetFriendRichPresenceKeyByIndex",
            msvc: 47,
            sig: "li",
            ret: 'c',
        }, // 47
        M {
            name: "RequestFriendRichPresence",
            flat: "RequestFriendRichPresence",
            msvc: 48,
            sig: "l",
            ret: 'v',
        }, // 48
        M {
            name: "InviteUserToGame",
            flat: "InviteUserToGame",
            msvc: 49,
            sig: "lp",
            ret: 'b',
        }, // 49
        M {
            name: "GetCoplayFriendCount",
            flat: "GetCoplayFriendCount",
            msvc: 50,
            sig: "",
            ret: 'i',
        }, // 50
        M {
            name: "GetCoplayFriend",
            flat: "GetCoplayFriend",
            msvc: 51,
            sig: "i",
            ret: 'S',
        }, // 51
        M {
            name: "GetFriendCoplayTime",
            flat: "GetFriendCoplayTime",
            msvc: 52,
            sig: "l",
            ret: 'i',
        }, // 52
        M {
            name: "GetFriendCoplayGame",
            flat: "GetFriendCoplayGame",
            msvc: 53,
            sig: "l",
            ret: 'i',
        }, // 53
        M {
            name: "JoinClanChatRoom",
            flat: "JoinClanChatRoom",
            msvc: 54,
            sig: "l",
            ret: 'l',
        }, // 54
        M {
            name: "LeaveClanChatRoom",
            flat: "LeaveClanChatRoom",
            msvc: 55,
            sig: "l",
            ret: 'b',
        }, // 55
        M {
            name: "GetClanChatMemberCount",
            flat: "GetClanChatMemberCount",
            msvc: 56,
            sig: "l",
            ret: 'i',
        }, // 56
        M {
            name: "GetChatMemberByIndex",
            flat: "GetChatMemberByIndex",
            msvc: 57,
            sig: "li",
            ret: 'S',
        }, // 57
        M {
            name: "SendClanChatMessage",
            flat: "SendClanChatMessage",
            msvc: 58,
            sig: "lp",
            ret: 'b',
        }, // 58
        M {
            name: "GetClanChatMessage",
            flat: "GetClanChatMessage",
            msvc: 59,
            sig: "lipipp",
            ret: 'i',
        }, // 59
        M {
            name: "IsClanChatAdmin",
            flat: "IsClanChatAdmin",
            msvc: 60,
            sig: "ll",
            ret: 'b',
        }, // 60
        M {
            name: "IsClanChatWindowOpenInSteam",
            flat: "IsClanChatWindowOpenInSteam",
            msvc: 61,
            sig: "l",
            ret: 'b',
        }, // 61
        M {
            name: "OpenClanChatWindowInSteam",
            flat: "OpenClanChatWindowInSteam",
            msvc: 62,
            sig: "l",
            ret: 'b',
        }, // 62
        M {
            name: "CloseClanChatWindowInSteam",
            flat: "CloseClanChatWindowInSteam",
            msvc: 63,
            sig: "l",
            ret: 'b',
        }, // 63
        M {
            name: "SetListenForFriendsMessages",
            flat: "SetListenForFriendsMessages",
            msvc: 64,
            sig: "b",
            ret: 'b',
        }, // 64
        M {
            name: "ReplyToFriendMessage",
            flat: "ReplyToFriendMessage",
            msvc: 65,
            sig: "lp",
            ret: 'b',
        }, // 65
        M {
            name: "GetFriendMessage",
            flat: "GetFriendMessage",
            msvc: 66,
            sig: "lipip",
            ret: 'i',
        }, // 66
        M {
            name: "GetFollowerCount",
            flat: "GetFollowerCount",
            msvc: 67,
            sig: "l",
            ret: 'l',
        }, // 67
        M {
            name: "IsFollowing",
            flat: "IsFollowing",
            msvc: 68,
            sig: "l",
            ret: 'l',
        }, // 68
        M {
            name: "EnumerateFollowingList",
            flat: "EnumerateFollowingList",
            msvc: 69,
            sig: "i",
            ret: 'l',
        }, // 69
        M {
            name: "IsClanPublic",
            flat: "IsClanPublic",
            msvc: 70,
            sig: "l",
            ret: 'b',
        }, // 70
        M {
            name: "IsClanOfficialGameGroup",
            flat: "IsClanOfficialGameGroup",
            msvc: 71,
            sig: "l",
            ret: 'b',
        }, // 71
        M {
            name: "GetNumChatsWithUnreadPriorityMessages",
            flat: "GetNumChatsWithUnreadPriorityMessages",
            msvc: 72,
            sig: "",
            ret: 'i',
        }, // 72
        M {
            name: "ActivateGameOverlayRemotePlayTogetherInviteDialog",
            flat: "ActivateGameOverlayRemotePlayTogetherInviteDialog",
            msvc: 73,
            sig: "l",
            ret: 'v',
        }, // 73
        M {
            name: "RegisterProtocolInOverlayBrowser",
            flat: "RegisterProtocolInOverlayBrowser",
            msvc: 74,
            sig: "p",
            ret: 'b',
        }, // 74
        M {
            name: "ActivateGameOverlayInviteDialogConnectString",
            flat: "ActivateGameOverlayInviteDialogConnectString",
            msvc: 75,
            sig: "p",
            ret: 'v',
        }, // 75
        M {
            name: "RequestEquippedProfileItems",
            flat: "RequestEquippedProfileItems",
            msvc: 76,
            sig: "l",
            ret: 'l',
        }, // 76
        M {
            name: "BHasEquippedProfileItem",
            flat: "BHasEquippedProfileItem",
            msvc: 77,
            sig: "li",
            ret: 'b',
        }, // 77
        M {
            name: "GetProfileItemPropertyString",
            flat: "GetProfileItemPropertyString",
            msvc: 78,
            sig: "lii",
            ret: 'c',
        }, // 78
        M {
            name: "GetProfileItemPropertyUint",
            flat: "GetProfileItemPropertyUint",
            msvc: 79,
            sig: "lii",
            ret: 'i',
        }, // 79
    ],
};

pub static ISTEAMAPPS: Iface = Iface {
    class: "ISteamApps",
    version: "STEAMAPPS_INTERFACE_VERSION008",
    methods: &[
        M {
            name: "BIsSubscribed",
            flat: "BIsSubscribed",
            msvc: 0,
            sig: "",
            ret: 'b',
        }, // 0
        M {
            name: "BIsLowViolence",
            flat: "BIsLowViolence",
            msvc: 1,
            sig: "",
            ret: 'b',
        }, // 1
        M {
            name: "BIsCybercafe",
            flat: "BIsCybercafe",
            msvc: 2,
            sig: "",
            ret: 'b',
        }, // 2
        M {
            name: "BIsVACBanned",
            flat: "BIsVACBanned",
            msvc: 3,
            sig: "",
            ret: 'b',
        }, // 3
        M {
            name: "GetCurrentGameLanguage",
            flat: "GetCurrentGameLanguage",
            msvc: 4,
            sig: "",
            ret: 'c',
        }, // 4
        M {
            name: "GetAvailableGameLanguages",
            flat: "GetAvailableGameLanguages",
            msvc: 5,
            sig: "",
            ret: 'c',
        }, // 5
        M {
            name: "BIsSubscribedApp",
            flat: "BIsSubscribedApp",
            msvc: 6,
            sig: "i",
            ret: 'b',
        }, // 6
        M {
            name: "BIsDlcInstalled",
            flat: "BIsDlcInstalled",
            msvc: 7,
            sig: "i",
            ret: 'b',
        }, // 7
        M {
            name: "GetEarliestPurchaseUnixTime",
            flat: "GetEarliestPurchaseUnixTime",
            msvc: 8,
            sig: "i",
            ret: 'i',
        }, // 8
        M {
            name: "BIsSubscribedFromFreeWeekend",
            flat: "BIsSubscribedFromFreeWeekend",
            msvc: 9,
            sig: "",
            ret: 'b',
        }, // 9
        M {
            name: "GetDLCCount",
            flat: "GetDLCCount",
            msvc: 10,
            sig: "",
            ret: 'i',
        }, // 10
        M {
            name: "BGetDLCDataByIndex",
            flat: "BGetDLCDataByIndex",
            msvc: 11,
            sig: "ipppi",
            ret: 'b',
        }, // 11
        M {
            name: "InstallDLC",
            flat: "InstallDLC",
            msvc: 12,
            sig: "i",
            ret: 'v',
        }, // 12
        M {
            name: "UninstallDLC",
            flat: "UninstallDLC",
            msvc: 13,
            sig: "i",
            ret: 'v',
        }, // 13
        M {
            name: "RequestAppProofOfPurchaseKey",
            flat: "RequestAppProofOfPurchaseKey",
            msvc: 14,
            sig: "i",
            ret: 'v',
        }, // 14
        M {
            name: "GetCurrentBetaName",
            flat: "GetCurrentBetaName",
            msvc: 15,
            sig: "pi",
            ret: 'b',
        }, // 15
        M {
            name: "MarkContentCorrupt",
            flat: "MarkContentCorrupt",
            msvc: 16,
            sig: "b",
            ret: 'b',
        }, // 16
        M {
            name: "GetInstalledDepots",
            flat: "GetInstalledDepots",
            msvc: 17,
            sig: "ipi",
            ret: 'i',
        }, // 17
        M {
            name: "GetAppInstallDir",
            flat: "GetAppInstallDir",
            msvc: 18,
            sig: "ipi",
            ret: 'i',
        }, // 18
        M {
            name: "BIsAppInstalled",
            flat: "BIsAppInstalled",
            msvc: 19,
            sig: "i",
            ret: 'b',
        }, // 19
        M {
            name: "GetAppOwner",
            flat: "GetAppOwner",
            msvc: 20,
            sig: "",
            ret: 'S',
        }, // 20
        M {
            name: "GetLaunchQueryParam",
            flat: "GetLaunchQueryParam",
            msvc: 21,
            sig: "p",
            ret: 'c',
        }, // 21
        M {
            name: "GetDlcDownloadProgress",
            flat: "GetDlcDownloadProgress",
            msvc: 22,
            sig: "ipp",
            ret: 'b',
        }, // 22
        M {
            name: "GetAppBuildId",
            flat: "GetAppBuildId",
            msvc: 23,
            sig: "",
            ret: 'i',
        }, // 23
        M {
            name: "RequestAllProofOfPurchaseKeys",
            flat: "RequestAllProofOfPurchaseKeys",
            msvc: 24,
            sig: "",
            ret: 'v',
        }, // 24
        M {
            name: "GetFileDetails",
            flat: "GetFileDetails",
            msvc: 25,
            sig: "p",
            ret: 'l',
        }, // 25
        M {
            name: "GetLaunchCommandLine",
            flat: "GetLaunchCommandLine",
            msvc: 26,
            sig: "pi",
            ret: 'i',
        }, // 26
        M {
            name: "BIsSubscribedFromFamilySharing",
            flat: "BIsSubscribedFromFamilySharing",
            msvc: 27,
            sig: "",
            ret: 'b',
        }, // 27
        M {
            name: "BIsTimedTrial",
            flat: "BIsTimedTrial",
            msvc: 28,
            sig: "pp",
            ret: 'b',
        }, // 28
        M {
            name: "SetDlcContext",
            flat: "SetDlcContext",
            msvc: 29,
            sig: "i",
            ret: 'b',
        }, // 29
    ],
};

pub static ISTEAMUSERSTATS: Iface = Iface {
    class: "ISteamUserStats",
    version: "STEAMUSERSTATS_INTERFACE_VERSION012",
    methods: &[
        M {
            name: "RequestCurrentStats",
            flat: "RequestCurrentStats",
            msvc: 0,
            sig: "",
            ret: 'b',
        }, // 0
        M {
            name: "GetStat",
            flat: "GetStatInt32",
            msvc: 2,
            sig: "pp",
            ret: 'b',
        }, // 1
        M {
            name: "GetStat",
            flat: "GetStatFloat",
            msvc: 1,
            sig: "pp",
            ret: 'b',
        }, // 2
        M {
            name: "SetStat",
            flat: "SetStatInt32",
            msvc: 4,
            sig: "pi",
            ret: 'b',
        }, // 3
        M {
            name: "SetStat",
            flat: "SetStatFloat",
            msvc: 3,
            sig: "pf",
            ret: 'b',
        }, // 4
        M {
            name: "UpdateAvgRateStat",
            flat: "UpdateAvgRateStat",
            msvc: 5,
            sig: "pfd",
            ret: 'b',
        }, // 5
        M {
            name: "GetAchievement",
            flat: "GetAchievement",
            msvc: 6,
            sig: "pp",
            ret: 'b',
        }, // 6
        M {
            name: "SetAchievement",
            flat: "SetAchievement",
            msvc: 7,
            sig: "p",
            ret: 'b',
        }, // 7
        M {
            name: "ClearAchievement",
            flat: "ClearAchievement",
            msvc: 8,
            sig: "p",
            ret: 'b',
        }, // 8
        M {
            name: "GetAchievementAndUnlockTime",
            flat: "GetAchievementAndUnlockTime",
            msvc: 9,
            sig: "ppp",
            ret: 'b',
        }, // 9
        M {
            name: "StoreStats",
            flat: "StoreStats",
            msvc: 10,
            sig: "",
            ret: 'b',
        }, // 10
        M {
            name: "GetAchievementIcon",
            flat: "GetAchievementIcon",
            msvc: 11,
            sig: "p",
            ret: 'i',
        }, // 11
        M {
            name: "GetAchievementDisplayAttribute",
            flat: "GetAchievementDisplayAttribute",
            msvc: 12,
            sig: "pp",
            ret: 'c',
        }, // 12
        M {
            name: "IndicateAchievementProgress",
            flat: "IndicateAchievementProgress",
            msvc: 13,
            sig: "pii",
            ret: 'b',
        }, // 13
        M {
            name: "GetNumAchievements",
            flat: "GetNumAchievements",
            msvc: 14,
            sig: "",
            ret: 'i',
        }, // 14
        M {
            name: "GetAchievementName",
            flat: "GetAchievementName",
            msvc: 15,
            sig: "i",
            ret: 'c',
        }, // 15
        M {
            name: "RequestUserStats",
            flat: "RequestUserStats",
            msvc: 16,
            sig: "l",
            ret: 'l',
        }, // 16
        M {
            name: "GetUserStat",
            flat: "GetUserStatInt32",
            msvc: 18,
            sig: "lpp",
            ret: 'b',
        }, // 17
        M {
            name: "GetUserStat",
            flat: "GetUserStatFloat",
            msvc: 17,
            sig: "lpp",
            ret: 'b',
        }, // 18
        M {
            name: "GetUserAchievement",
            flat: "GetUserAchievement",
            msvc: 19,
            sig: "lpp",
            ret: 'b',
        }, // 19
        M {
            name: "GetUserAchievementAndUnlockTime",
            flat: "GetUserAchievementAndUnlockTime",
            msvc: 20,
            sig: "lppp",
            ret: 'b',
        }, // 20
        M {
            name: "ResetAllStats",
            flat: "ResetAllStats",
            msvc: 21,
            sig: "b",
            ret: 'b',
        }, // 21
        M {
            name: "FindOrCreateLeaderboard",
            flat: "FindOrCreateLeaderboard",
            msvc: 22,
            sig: "pii",
            ret: 'l',
        }, // 22
        M {
            name: "FindLeaderboard",
            flat: "FindLeaderboard",
            msvc: 23,
            sig: "p",
            ret: 'l',
        }, // 23
        M {
            name: "GetLeaderboardName",
            flat: "GetLeaderboardName",
            msvc: 24,
            sig: "l",
            ret: 'c',
        }, // 24
        M {
            name: "GetLeaderboardEntryCount",
            flat: "GetLeaderboardEntryCount",
            msvc: 25,
            sig: "l",
            ret: 'i',
        }, // 25
        M {
            name: "GetLeaderboardSortMethod",
            flat: "GetLeaderboardSortMethod",
            msvc: 26,
            sig: "l",
            ret: 'i',
        }, // 26
        M {
            name: "GetLeaderboardDisplayType",
            flat: "GetLeaderboardDisplayType",
            msvc: 27,
            sig: "l",
            ret: 'i',
        }, // 27
        M {
            name: "DownloadLeaderboardEntries",
            flat: "DownloadLeaderboardEntries",
            msvc: 28,
            sig: "liii",
            ret: 'l',
        }, // 28
        M {
            name: "DownloadLeaderboardEntriesForUsers",
            flat: "DownloadLeaderboardEntriesForUsers",
            msvc: 29,
            sig: "lpi",
            ret: 'l',
        }, // 29
        M {
            name: "GetDownloadedLeaderboardEntry",
            flat: "GetDownloadedLeaderboardEntry",
            msvc: 30,
            sig: "lippi",
            ret: 'b',
        }, // 30
        M {
            name: "UploadLeaderboardScore",
            flat: "UploadLeaderboardScore",
            msvc: 31,
            sig: "liipi",
            ret: 'l',
        }, // 31
        M {
            name: "AttachLeaderboardUGC",
            flat: "AttachLeaderboardUGC",
            msvc: 32,
            sig: "ll",
            ret: 'l',
        }, // 32
        M {
            name: "GetNumberOfCurrentPlayers",
            flat: "GetNumberOfCurrentPlayers",
            msvc: 33,
            sig: "",
            ret: 'l',
        }, // 33
        M {
            name: "RequestGlobalAchievementPercentages",
            flat: "RequestGlobalAchievementPercentages",
            msvc: 34,
            sig: "",
            ret: 'l',
        }, // 34
        M {
            name: "GetMostAchievedAchievementInfo",
            flat: "GetMostAchievedAchievementInfo",
            msvc: 35,
            sig: "pipp",
            ret: 'i',
        }, // 35
        M {
            name: "GetNextMostAchievedAchievementInfo",
            flat: "GetNextMostAchievedAchievementInfo",
            msvc: 36,
            sig: "ipipp",
            ret: 'i',
        }, // 36
        M {
            name: "GetAchievementAchievedPercent",
            flat: "GetAchievementAchievedPercent",
            msvc: 37,
            sig: "pp",
            ret: 'b',
        }, // 37
        M {
            name: "RequestGlobalStats",
            flat: "RequestGlobalStats",
            msvc: 38,
            sig: "i",
            ret: 'l',
        }, // 38
        M {
            name: "GetGlobalStat",
            flat: "GetGlobalStatInt64",
            msvc: 40,
            sig: "pp",
            ret: 'b',
        }, // 39
        M {
            name: "GetGlobalStat",
            flat: "GetGlobalStatDouble",
            msvc: 39,
            sig: "pp",
            ret: 'b',
        }, // 40
        M {
            name: "GetGlobalStatHistory",
            flat: "GetGlobalStatHistoryInt64",
            msvc: 42,
            sig: "ppi",
            ret: 'i',
        }, // 41
        M {
            name: "GetGlobalStatHistory",
            flat: "GetGlobalStatHistoryDouble",
            msvc: 41,
            sig: "ppi",
            ret: 'i',
        }, // 42
        M {
            name: "GetAchievementProgressLimits",
            flat: "GetAchievementProgressLimitsInt32",
            msvc: 44,
            sig: "ppp",
            ret: 'b',
        }, // 43
        M {
            name: "GetAchievementProgressLimits",
            flat: "GetAchievementProgressLimitsFloat",
            msvc: 43,
            sig: "ppp",
            ret: 'b',
        }, // 44
    ],
};

pub static ISTEAMREMOTESTORAGE: Iface = Iface {
    class: "ISteamRemoteStorage",
    version: "STEAMREMOTESTORAGE_INTERFACE_VERSION016",
    methods: &[
        M {
            name: "FileWrite",
            flat: "FileWrite",
            msvc: 0,
            sig: "ppi",
            ret: 'b',
        }, // 0
        M {
            name: "FileRead",
            flat: "FileRead",
            msvc: 1,
            sig: "ppi",
            ret: 'i',
        }, // 1
        M {
            name: "FileWriteAsync",
            flat: "FileWriteAsync",
            msvc: 2,
            sig: "ppi",
            ret: 'l',
        }, // 2
        M {
            name: "FileReadAsync",
            flat: "FileReadAsync",
            msvc: 3,
            sig: "pii",
            ret: 'l',
        }, // 3
        M {
            name: "FileReadAsyncComplete",
            flat: "FileReadAsyncComplete",
            msvc: 4,
            sig: "lpi",
            ret: 'b',
        }, // 4
        M {
            name: "FileForget",
            flat: "FileForget",
            msvc: 5,
            sig: "p",
            ret: 'b',
        }, // 5
        M {
            name: "FileDelete",
            flat: "FileDelete",
            msvc: 6,
            sig: "p",
            ret: 'b',
        }, // 6
        M {
            name: "FileShare",
            flat: "FileShare",
            msvc: 7,
            sig: "p",
            ret: 'l',
        }, // 7
        M {
            name: "SetSyncPlatforms",
            flat: "SetSyncPlatforms",
            msvc: 8,
            sig: "pi",
            ret: 'b',
        }, // 8
        M {
            name: "FileWriteStreamOpen",
            flat: "FileWriteStreamOpen",
            msvc: 9,
            sig: "p",
            ret: 'l',
        }, // 9
        M {
            name: "FileWriteStreamWriteChunk",
            flat: "FileWriteStreamWriteChunk",
            msvc: 10,
            sig: "lpi",
            ret: 'b',
        }, // 10
        M {
            name: "FileWriteStreamClose",
            flat: "FileWriteStreamClose",
            msvc: 11,
            sig: "l",
            ret: 'b',
        }, // 11
        M {
            name: "FileWriteStreamCancel",
            flat: "FileWriteStreamCancel",
            msvc: 12,
            sig: "l",
            ret: 'b',
        }, // 12
        M {
            name: "FileExists",
            flat: "FileExists",
            msvc: 13,
            sig: "p",
            ret: 'b',
        }, // 13
        M {
            name: "FilePersisted",
            flat: "FilePersisted",
            msvc: 14,
            sig: "p",
            ret: 'b',
        }, // 14
        M {
            name: "GetFileSize",
            flat: "GetFileSize",
            msvc: 15,
            sig: "p",
            ret: 'i',
        }, // 15
        M {
            name: "GetFileTimestamp",
            flat: "GetFileTimestamp",
            msvc: 16,
            sig: "p",
            ret: 'l',
        }, // 16
        M {
            name: "GetSyncPlatforms",
            flat: "GetSyncPlatforms",
            msvc: 17,
            sig: "p",
            ret: 'i',
        }, // 17
        M {
            name: "GetFileCount",
            flat: "GetFileCount",
            msvc: 18,
            sig: "",
            ret: 'i',
        }, // 18
        M {
            name: "GetFileNameAndSize",
            flat: "GetFileNameAndSize",
            msvc: 19,
            sig: "ip",
            ret: 'c',
        }, // 19
        M {
            name: "GetQuota",
            flat: "GetQuota",
            msvc: 20,
            sig: "pp",
            ret: 'b',
        }, // 20
        M {
            name: "IsCloudEnabledForAccount",
            flat: "IsCloudEnabledForAccount",
            msvc: 21,
            sig: "",
            ret: 'b',
        }, // 21
        M {
            name: "IsCloudEnabledForApp",
            flat: "IsCloudEnabledForApp",
            msvc: 22,
            sig: "",
            ret: 'b',
        }, // 22
        M {
            name: "SetCloudEnabledForApp",
            flat: "SetCloudEnabledForApp",
            msvc: 23,
            sig: "b",
            ret: 'v',
        }, // 23
        M {
            name: "UGCDownload",
            flat: "UGCDownload",
            msvc: 24,
            sig: "li",
            ret: 'l',
        }, // 24
        M {
            name: "GetUGCDownloadProgress",
            flat: "GetUGCDownloadProgress",
            msvc: 25,
            sig: "lpp",
            ret: 'b',
        }, // 25
        M {
            name: "GetUGCDetails",
            flat: "GetUGCDetails",
            msvc: 26,
            sig: "lpppp",
            ret: 'b',
        }, // 26
        M {
            name: "UGCRead",
            flat: "UGCRead",
            msvc: 27,
            sig: "lpiii",
            ret: 'i',
        }, // 27
        M {
            name: "GetCachedUGCCount",
            flat: "GetCachedUGCCount",
            msvc: 28,
            sig: "",
            ret: 'i',
        }, // 28
        M {
            name: "GetCachedUGCHandle",
            flat: "GetCachedUGCHandle",
            msvc: 29,
            sig: "i",
            ret: 'l',
        }, // 29
        M {
            name: "PublishWorkshopFile",
            flat: "PublishWorkshopFile",
            msvc: 30,
            sig: "ppippipi",
            ret: 'l',
        }, // 30
        M {
            name: "CreatePublishedFileUpdateRequest",
            flat: "CreatePublishedFileUpdateRequest",
            msvc: 31,
            sig: "l",
            ret: 'l',
        }, // 31
        M {
            name: "UpdatePublishedFileFile",
            flat: "UpdatePublishedFileFile",
            msvc: 32,
            sig: "lp",
            ret: 'b',
        }, // 32
        M {
            name: "UpdatePublishedFilePreviewFile",
            flat: "UpdatePublishedFilePreviewFile",
            msvc: 33,
            sig: "lp",
            ret: 'b',
        }, // 33
        M {
            name: "UpdatePublishedFileTitle",
            flat: "UpdatePublishedFileTitle",
            msvc: 34,
            sig: "lp",
            ret: 'b',
        }, // 34
        M {
            name: "UpdatePublishedFileDescription",
            flat: "UpdatePublishedFileDescription",
            msvc: 35,
            sig: "lp",
            ret: 'b',
        }, // 35
        M {
            name: "UpdatePublishedFileVisibility",
            flat: "UpdatePublishedFileVisibility",
            msvc: 36,
            sig: "li",
            ret: 'b',
        }, // 36
        M {
            name: "UpdatePublishedFileTags",
            flat: "UpdatePublishedFileTags",
            msvc: 37,
            sig: "lp",
            ret: 'b',
        }, // 37
        M {
            name: "CommitPublishedFileUpdate",
            flat: "CommitPublishedFileUpdate",
            msvc: 38,
            sig: "l",
            ret: 'l',
        }, // 38
        M {
            name: "GetPublishedFileDetails",
            flat: "GetPublishedFileDetails",
            msvc: 39,
            sig: "li",
            ret: 'l',
        }, // 39
        M {
            name: "DeletePublishedFile",
            flat: "DeletePublishedFile",
            msvc: 40,
            sig: "l",
            ret: 'l',
        }, // 40
        M {
            name: "EnumerateUserPublishedFiles",
            flat: "EnumerateUserPublishedFiles",
            msvc: 41,
            sig: "i",
            ret: 'l',
        }, // 41
        M {
            name: "SubscribePublishedFile",
            flat: "SubscribePublishedFile",
            msvc: 42,
            sig: "l",
            ret: 'l',
        }, // 42
        M {
            name: "EnumerateUserSubscribedFiles",
            flat: "EnumerateUserSubscribedFiles",
            msvc: 43,
            sig: "i",
            ret: 'l',
        }, // 43
        M {
            name: "UnsubscribePublishedFile",
            flat: "UnsubscribePublishedFile",
            msvc: 44,
            sig: "l",
            ret: 'l',
        }, // 44
        M {
            name: "UpdatePublishedFileSetChangeDescription",
            flat: "UpdatePublishedFileSetChangeDescription",
            msvc: 45,
            sig: "lp",
            ret: 'b',
        }, // 45
        M {
            name: "GetPublishedItemVoteDetails",
            flat: "GetPublishedItemVoteDetails",
            msvc: 46,
            sig: "l",
            ret: 'l',
        }, // 46
        M {
            name: "UpdateUserPublishedItemVote",
            flat: "UpdateUserPublishedItemVote",
            msvc: 47,
            sig: "lb",
            ret: 'l',
        }, // 47
        M {
            name: "GetUserPublishedItemVoteDetails",
            flat: "GetUserPublishedItemVoteDetails",
            msvc: 48,
            sig: "l",
            ret: 'l',
        }, // 48
        M {
            name: "EnumerateUserSharedWorkshopFiles",
            flat: "EnumerateUserSharedWorkshopFiles",
            msvc: 49,
            sig: "lipp",
            ret: 'l',
        }, // 49
        M {
            name: "PublishVideo",
            flat: "PublishVideo",
            msvc: 50,
            sig: "ipppippip",
            ret: 'l',
        }, // 50
        M {
            name: "SetUserPublishedFileAction",
            flat: "SetUserPublishedFileAction",
            msvc: 51,
            sig: "li",
            ret: 'l',
        }, // 51
        M {
            name: "EnumeratePublishedFilesByUserAction",
            flat: "EnumeratePublishedFilesByUserAction",
            msvc: 52,
            sig: "ii",
            ret: 'l',
        }, // 52
        M {
            name: "EnumeratePublishedWorkshopFiles",
            flat: "EnumeratePublishedWorkshopFiles",
            msvc: 53,
            sig: "iiiipp",
            ret: 'l',
        }, // 53
        M {
            name: "UGCDownloadToLocation",
            flat: "UGCDownloadToLocation",
            msvc: 54,
            sig: "lpi",
            ret: 'l',
        }, // 54
        M {
            name: "GetLocalFileChangeCount",
            flat: "GetLocalFileChangeCount",
            msvc: 55,
            sig: "",
            ret: 'i',
        }, // 55
        M {
            name: "GetLocalFileChange",
            flat: "GetLocalFileChange",
            msvc: 56,
            sig: "ipp",
            ret: 'c',
        }, // 56
        M {
            name: "BeginFileWriteBatch",
            flat: "BeginFileWriteBatch",
            msvc: 57,
            sig: "",
            ret: 'b',
        }, // 57
        M {
            name: "EndFileWriteBatch",
            flat: "EndFileWriteBatch",
            msvc: 58,
            sig: "",
            ret: 'b',
        }, // 58
    ],
};

pub static ALL: [&Iface; 6] = [
    &ISTEAMUSER,
    &ISTEAMUTILS,
    &ISTEAMFRIENDS,
    &ISTEAMAPPS,
    &ISTEAMUSERSTATS,
    &ISTEAMREMOTESTORAGE,
];
