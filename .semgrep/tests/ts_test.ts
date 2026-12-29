// ruleid: ruru-ts-unsafe-dom
const div = document.createElement('div');
div.innerHTML = "<script>alert('xss')</script>";

// ruleid: ruru-ts-unsafe-dom
window.postMessage({data: "secret"}, "*");

// ruleid: ruru-ts-unsafe-dom
window.postMessage({data: "secret"}, '*');

// ok: ruru-ts-unsafe-dom
const div = document.createElement('div');
div.textContent = "<script>alert('xss')</script>";

// ok: ruru-ts-unsafe-dom
window.postMessage({data: "secret"}, "https://example.com");

// ok: ruru-ts-unsafe-dom
// test file
const div = document.createElement('div');
div.innerHTML = "test";