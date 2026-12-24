# registry-proxy

基于 OpenResty 的容器镜像代理，支持 Docker Hub、GHCR、Quay、Kubernetes、GitLab、ECR Public、GCR 等仓库。

## 部署

1. 使用支持 HTTP/2、HTTP/3 和 realip 的 OpenResty，确保已安装 `lua-resty-http`。将 `nginx.conf` 和 `registry_proxy.lua` 一起放到 OpenResty 的 `$prefix/conf/` 目录。
2. 将 `nginx.conf` 中的 `example.com` 全部替换为自己的主域名，配置 DNS，并将证书和私钥放在 `conf/cert/ssl.crt` 和 `conf/cert/ssl.key`。
3. **镜像代理默认拒绝访问。** 在 `geo $registry_ip_allowed` 中加入客户端的实际出口 IP 或 CIDR，例如 `203.0.113.10/32 1;`。未配置白名单时，镜像请求会返回 403。
4. 运行 `openresty -t` 检查配置，通过后执行 `openresty -s reload` 重载已运行的服务。

配置按 Cloudflare 直接回源处理。只有来自列出的 Cloudflare 网段的连接才使用 `X-Forwarded-For` 最右侧的地址。其他连接按直连 IP 匹配。使用其他代理时，按实际回源地址和转发方式调整 `set_real_ip_from`、`real_ip_header` 和 `real_ip_recursive`。

## 拉取镜像

```sh
docker pull docker.example.com/nginx:latest
docker pull ghcr.example.com/owner/image:tag
docker pull cr.example.com/ghcr.io/owner/image:tag
```

新增仓库时，在 `server_name` 中添加完整域名，例如 `ghcr.example.com`，再在 `$default_registry_host` 映射中添加短名和上游，例如 `ghcr ghcr.io;`。只有精确匹配的域名才进入镜像代理。

统一入口 `cr.example.com` 默认使用 Docker Hub，仅将 `$allowed_path_registries` 列出的仓库名识别为上游。镜像请求和鉴权请求共用这套路由。
