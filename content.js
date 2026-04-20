'use strict';

// ============================================================
// Content Script — QR/Barcode scan all images on page
// ============================================================

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.action !== 'SCAN_PAGE') return;

  const images = Array.from(document.querySelectorAll('img'));

  if (images.length === 0) {
    sendResponse({ results: [] });
    return true;
  }

  const promises = images.map(img => {
    return new Promise((resolve) => {
      try {
        const canvas  = document.createElement('canvas');
        canvas.width  = img.naturalWidth  || img.width  || 100;
        canvas.height = img.naturalHeight || img.height || 100;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);

        if (typeof jsQR !== 'undefined') {
          const code = jsQR(imageData.data, canvas.width, canvas.height, {
            inversionAttempts: 'dontInvert'
          });
          if (code) {
            resolve({ type: 'QR Code', value: code.data });
            return;
          }
        }
        resolve(null);
      } catch (_) {
        resolve(null);
      }
    });
  });

  Promise.all(promises).then(results => {
    const found = results.filter(r => r !== null);
    sendResponse({ results: found });
  });

  return true; // async response
});