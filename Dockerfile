FROM docker.io/library/golang:1.26 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /avatar ./cmd/avatar

FROM ghcr.io/makethisright/cybuntu-minimal:latest
COPY --from=build /avatar /usr/local/bin/avatar
COPY deploy/avatar.service /etc/systemd/system/avatar.service
RUN systemctl enable avatar.service

LABEL "cyac.nullvoid.space/expose.avatar"="8788"
LABEL "cyac.nullvoid.space/credential.avatar-env"="avatar settings as KEY=value lines: AVATAR_CLIENT_ID, AVATAR_CLIENT_SECRET, AVATAR_ALLOWED_USERS, and optionally AVATAR_PROVIDER, AVATAR_OIDC_ISSUER, AVATAR_PUBLIC_URL"
