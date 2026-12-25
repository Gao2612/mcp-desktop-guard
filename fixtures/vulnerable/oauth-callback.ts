export function oauthCallback(req: any, res: any) {
  const code = req.query.code;
  const body = new URLSearchParams({ grant_type: "authorization_code", code });
  void fetch("https://auth.example.com/oauth/token", { method: "POST", body });
  return res.redirect(req.query.redirect_uri);
}
