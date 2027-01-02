importScripts("https://www.gstatic.com/firebasejs/10.14.1/firebase-app-compat.js");
importScripts("https://www.gstatic.com/firebasejs/10.14.1/firebase-messaging-compat.js");

firebase.initializeApp({
  apiKey: "AIzaSyBBle8z5SeTcZbx2DUME9h4rugsBdi8WY0",
  authDomain: "meetfeed-1fde1.firebaseapp.com",
  projectId: "meetfeed-1fde1",
  storageBucket: "meetfeed-1fde1.firebasestorage.app",
  messagingSenderId: "258750242427",
  appId: "1:258750242427:web:940562a676659cef508cde"
});

const messaging = firebase.messaging();

messaging.onBackgroundMessage((payload) => {
  const data = payload.data || {};
  const title = data.title || "New Meetfeed message";
  const options = {
    body: data.body || "You received a new message.",
    tag: "meetfeed-chat-" + (data.chatId || "message"),
    renotify: true,
    data: {
      chatId: data.chatId || "",
      link: self.location.origin + "/?mfChatId=" + encodeURIComponent(data.chatId || "")
    }
  };
  return self.registration.showNotification(title, options);
});

self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const link = event.notification.data && event.notification.data.link;
  if (!link) return;
  event.waitUntil((async () => {
    const windows = await clients.matchAll({ type: "window", includeUncontrolled: true });
    for (const client of windows) {
      if ("focus" in client) {
        await client.navigate(link);
        return client.focus();
      }
    }
    if (clients.openWindow) return clients.openWindow(link);
  })());
});
