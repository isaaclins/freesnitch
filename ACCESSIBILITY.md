# Accessibility

I want FreeFirewall to work for everyone who uses a Mac, including people who use VoiceOver or the keyboard instead of a pointer. This page says what works today, what doesn't yet, and how to tell me when something is in your way.

It describes what is on `main`. It was last checked on 3 December 2026, on macOS 27.0.1, as described under [How this was checked](#how-this-was-checked).

## Supported macOS versions

FreeFirewall runs on macOS 13 Ventura and later, on Apple Silicon and Intel. The connection map on the Network Monitor needs macOS 14 Sonoma or later. On macOS 13 the rest of the app works the same, without the map.

## VoiceOver

FreeFirewall is built with standard SwiftUI and AppKit controls (lists, tables, buttons, toggles, sheets), so VoiceOver reads them the way it reads other Mac apps.

- Icon-only buttons have spoken names: allow, deny and remove-rule on each Network Monitor row (they name the app or host they act on), add, import and export rules, edit and search a blocklist, create and delete a profile, reload on Insights, and the close buttons on banners and the map.
- Buttons that can't be used right now are reported as dimmed, not just drawn faded.
- Each place on the connection map is a pin with its name and number of connections. The map's menu, the house button in the corner named "Locations and your Mac", lists every place that has a pin under Locations, with the same counts. Picking one opens the place's card with the apps that reached it.
- A new connection alert asks VoiceOver to announce it ("Weather wants to connect to weatherkit.apple.com") when it appears and when the next one replaces it, and its window is named Connection Alert.
- Checkboxes that turn a blocklist on or off (Rules and Profiles) are named after the list, and the blocklist editor's fields are named Name, URL and Entries.
- Pictures that only repeat the text next to them, such as app icons and status symbols, are skipped, so VoiceOver doesn't read symbol names like "Selected". The steps of the uninstall dialog say Done, In progress, Not started or Needs attention.
- Traffic bars on the Network Monitor are read as "Sent ..., received ...".
- The three panes of the Rules page are named Categories, Rules and Information.
- The menu bar icon is named FreeFirewall.

## Keyboard

- **Command-1 to Command-5** switch between Network Monitor, Rules, Insights, Profiles and Settings, in the order of the sidebar.
- **Command-F** puts the cursor in the search field of the current page.
- **Tab** and **Shift-Tab** move between the category list, the rules table and the Information pane on the Rules page.
- **Delete** removes the selected rules or blocklist entries, and on the Network Monitor the rule on the selected row.
- **Command-C** copies the selected rows on the Network Monitor, Rules, Insights and blocklist pages.
- **Return** confirms and **Escape** cancels in connection alerts, sheets and confirmation dialogs. In a connection alert, Return allows and Escape denies, with the choices shown in the alert.
- With macOS's default keyboard setting, Tab moves between lists and text fields only. To reach every button, checkbox and menu with Tab (for example the alert's "Remember this decision" and "Applies to"), turn on **Keyboard navigation** in System Settings > Keyboard.

## System settings FreeFirewall follows

FreeFirewall uses system colours and fonts, so it follows Light and Dark appearance, Increase Contrast, Reduce Transparency and your accent colour. Allow and deny don't rely on colour alone: each has its own symbol and spoken name.

## Known gaps

- The connection map is easier to use with a pointer than with the keyboard. The same places are in the map's Locations menu, and the same connections in the Network Monitor tree next to it.
- Apple's map itself has no spoken name and exposes a few unnamed buttons for its own map features. They come from macOS, not FreeFirewall, and can be skipped; every FreeFirewall pin has a name.
- I haven't yet listened to the app with VoiceOver speaking, so whether the alert announcement is heard while another app is in front isn't confirmed, and I haven't tabbed through every screen with Keyboard navigation turned on. Both are still open in [#394](https://github.com/isaaclins/freefirewall/issues/394). If something reads oddly, please tell me (below).
- The app is in English and Russian so far. Help with other languages is welcome (see [CONTRIBUTING.md](CONTRIBUTING.md)).

## How this was checked

On 3 December 2026, on macOS 27.0.1, I went through every page (Network Monitor, Rules, Insights, Profiles, Settings), the menu bar popover, a connection alert, the uninstall sheet and the blocklist editor in demo mode (`FREESNITCH_DEMO=1`, see CONTRIBUTING.md). For each screen I read the accessibility tree VoiceOver reads (every element's name, role, value and actions, printed by `Scripts/accessibility_tree.swift`) and drove it with the keyboard only: Tab and Shift-Tab, Command-1 to Command-5, Command-F, Return and Escape. The barriers found during [#394](https://github.com/isaaclins/freefirewall/issues/394) were fixed in [#682](https://github.com/isaaclins/freefirewall/pull/682):

- On the Rules page, the add, import and export buttons were all read as "Rules", and the add-list and refresh buttons as "Categories".
- Blocklist checkboxes on Rules and Profiles had no name.
- The map's house button was read as "House In A Filled Circle" ([#638](https://github.com/isaaclins/freefirewall/issues/638)), and its Locations list stopped at 15 places while the map can show more.
- A connection alert had no window name and was not announced when it appeared. Now both the first question and the next one after it are announced, checked by listening for the app's announcements with Finder in front (`Scripts/accessibility_tree.swift <pid> listen`, `FREESNITCH_DEMO_WINDOW=alert-queue`).
- The blocklist editor's URL field was named by its example address.
- Decorative icons were read by their symbol names.

## Report a barrier

If something in FreeFirewall is hard or impossible for you to use, please [open an issue](https://github.com/isaaclins/freefirewall/issues/new/choose) and start the title with "Accessibility:". Tell me what you tried to do, what assistive technology you use (VoiceOver, Full Keyboard Access, Voice Control, Zoom, ...), your macOS version and your FreeFirewall version (Settings > About).

If you'd rather not post in public, write to [freesnitch@isaaclins.com](mailto:freesnitch@isaaclins.com).

Barriers are treated as bugs, not as feature requests.
