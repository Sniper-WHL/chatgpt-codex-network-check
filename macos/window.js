ObjC.import('Cocoa');
ObjC.import('WebKit');

// Keep delegate and window references alive for the application run loop.
var networkApp, networkWindow, networkWebView, networkDelegate;

function run(argv) {
    if (!argv.length) throw new Error('Missing local application URL');
    networkApp = $.NSApplication.sharedApplication;
    networkApp.setActivationPolicy($.NSApplicationActivationPolicyRegular);
    $.NSProcessInfo.processInfo.setProcessName('ChatGPT 与 Codex 网络检测');

    ObjC.registerSubclass({
        name: 'NetworkCheckWindowDelegate',
        superclass: 'NSObject',
        protocols: ['NSWindowDelegate'],
        methods: {
            'windowWillClose:': {
                types: ['void', ['id']],
                implementation: function () { networkApp.terminate($()); }
            },
            'quitApp:': {
                types: ['void', ['id']],
                implementation: function () { networkApp.terminate($()); }
            }
        }
    });
    networkDelegate = $.NetworkCheckWindowDelegate.alloc.init;
    var menu = $.NSMenu.alloc.init;
    var appItem = $.NSMenuItem.alloc.init;
    menu.addItem(appItem);
    var appMenu = $.NSMenu.alloc.initWithTitle('网络检测');
    var quit = $.NSMenuItem.alloc.initWithTitleActionKeyEquivalent('退出网络检测', 'quitApp:', 'q');
    quit.target = networkDelegate;
    appMenu.addItem(quit);
    appItem.submenu = appMenu;
    var editItem = $.NSMenuItem.alloc.init;
    editItem.title = '编辑';
    var editMenu = $.NSMenu.alloc.initWithTitle('编辑');
    [['剪切', 'cut:', 'x'], ['复制', 'copy:', 'c'], ['粘贴', 'paste:', 'v'], ['全选', 'selectAll:', 'a']].forEach(function (item) {
        editMenu.addItem($.NSMenuItem.alloc.initWithTitleActionKeyEquivalent(item[0], item[1], item[2]));
    });
    editItem.submenu = editMenu;
    menu.addItem(editItem);
    networkApp.mainMenu = menu;

    networkWindow = $.NSWindow.alloc.initWithContentRectStyleMaskBackingDefer(
        $.NSMakeRect(0, 0, 1120, 810),
        $.NSWindowStyleMaskTitled | $.NSWindowStyleMaskClosable | $.NSWindowStyleMaskMiniaturizable | $.NSWindowStyleMaskResizable,
        $.NSBackingStoreBuffered,
        false
    );
    networkWindow.title = 'ChatGPT 与 Codex 网络检测';
    networkWindow.minSize = $.NSMakeSize(980, 700);
    networkWindow.releasedWhenClosed = false;
    networkWindow.delegate = networkDelegate;
    var config = $.WKWebViewConfiguration.alloc.init;
    networkWebView = $.WKWebView.alloc.initWithFrameConfiguration($.NSMakeRect(0, 0, 1120, 810), config);
    networkWebView.autoresizingMask = $.NSViewWidthSizable | $.NSViewHeightSizable;
    networkWindow.contentView.addSubview(networkWebView);
    networkWebView.loadRequest($.NSURLRequest.requestWithURL($.NSURL.URLWithString(argv[0])));
    if (argv.length > 1) {
        var image = $.NSImage.alloc.initWithContentsOfFile(argv[1]);
        if (!image.isNil()) networkApp.applicationIconImage = image;
    }
    networkWindow.center;
    networkWindow.makeKeyAndOrderFront($());
    networkApp.activateIgnoringOtherApps(true);
    networkApp.run;
}
