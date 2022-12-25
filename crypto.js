async function encryptPassword(password) {
    const key = await crypto.subtle.generateKey(
      {
        name: "AES-GCM",
        length: 256,
      },
      true,
      ["encrypt", "decrypt"]
    );
  
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv,
      },
      key,
      new TextEncoder().encode(password)
    );
  
    return {
      iv: iv,
      encryptedData: encrypted,
      key: key,
    };
  }
  
  async function decryptPassword(password) {
    const key = password.key;
    const iv = password.iv;
    const encryptedData = password.encryptedData;
  
    const decrypted = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: iv,
      },
      key,
      encryptedData
    );
  
    return new TextDecoder().decode(decrypted);
  }
  
  module.exports = {
    encryptPassword,
    decryptPassword,
  };
  