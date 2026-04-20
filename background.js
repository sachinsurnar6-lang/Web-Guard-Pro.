'use strict';

// ============================================================
// WebGuard - Phishing Detection Logic
// ============================================================

const PHISHING_KEYWORDS = [
  "login-verify",
  "account-suspended",
  "verify-identity",
  "secure-login",
  "banking-alert",
  "update-payment",
  "confirm-account",
  "password-reset-required"
];

const SAFE_DOMAINS = [
  "google.com",
  "youtube.com",
  "github.com",
  "microsoft.com",
  "apple.com",
  "amazon.com",
  "facebook.com",
  "twitter.com",
  "instagram.com",
  "linkedin.com"
];

function isSuspicious(url) {
  try {
    const urlObj   = new URL(url);
    const hostname = urlObj.hostname.toLowerCase();
    const fullUrl  = url.toLowerCase();

    // 1. Check safe/whitelisted domains
    for (const safe of SAFE_DOMAINS) {
      if (hostname === safe || hostname.endsWith("." + safe)) {
        return { suspicious: false, reason: "Trusted domain" };
      }
    }

    // 2. Check phishing keywords
    for (const keyword of PHISHING_KEYWORDS) {
      if (fullUrl.includes(keyword)) {
        return {
          suspicious: true,
          reason: `Suspicious keyword found: "${keyword}"`
        };
      }
    }

    // 3. Check raw IP address
    const ipPattern = /^(\d{1,3}\.){3}\d{1,3}$/;
    if (ipPattern.test(hostname)) {
      return {
        suspicious: true,
        reason: "Website uses IP address instead of domain name"
      };
    }

    // 4. Too many subdomains
    if (hostname.split(".").length > 4) {
      return {
        suspicious: true,
        reason: "Too many subdomains detected"
      };
    }

    // 5. Not using HTTPS
    if (urlObj.protocol === "http:") {
      return {
        suspicious: true,
        reason: "Website is not using secure HTTPS connection"
      };
    }

    return { suspicious: false, reason: "No threats detected" };

  } catch (e) {
    return { suspicious: false, reason: "Could not analyze URL" };
  }
}

// ============================================================
// WebGuard - Tab Listener (Badge Updates)
// ============================================================

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status === "complete" && tab.url) {
    const result = isSuspicious(tab.url);

    chrome.storage.local.set({
      [tabId]: {
        url:       tab.url,
        suspicious: result.suspicious,
        reason:    result.reason,
        timestamp: new Date().toISOString()
      }
    });

    if (result.suspicious) {
      chrome.action.setBadgeText({ tabId, text: "!" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#FF0000" });
    } else {
      chrome.action.setBadgeText({ tabId, text: "OK" });
      chrome.action.setBadgeBackgroundColor({ tabId, color: "#00CC00" });
    }
  }
});

// ============================================================
// Message Handler (WebGuard checkTab + QR install log)
// ============================================================

chrome.runtime.onInstalled.addListener(() => {
  console.log('WebGuard & QR Barcode Detector installed.');
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {

  // ── WebGuard: check current tab for phishing ──
  if (message.action === "checkTab") {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs[0]) {
        const result = isSuspicious(tabs[0].url);
        sendResponse({
          url: tabs[0].url,
          ...result
        });
      } else {
        sendResponse({ suspicious: false, reason: "No active tab found" });
      }
    });
    return true; // keep channel open for async sendResponse
  }

});