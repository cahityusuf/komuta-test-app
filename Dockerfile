# komuta-test-app: .NET 10 observability demo.
#
# Runtime image is the official Debian-based ASP.NET image (glibc). Komuta's
# OpenTelemetry auto-instrumentation for .NET is injected at runtime and needs a
# known libc; Alpine/chiseled variants are deliberately not used.

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY global.json ./
COPY src/KomutaTestApp/KomutaTestApp.csproj src/KomutaTestApp/
RUN dotnet restore src/KomutaTestApp/KomutaTestApp.csproj
COPY src/ src/
RUN dotnet publish src/KomutaTestApp/KomutaTestApp.csproj -c Release -o /app --no-restore -p:UseAppHost=false

FROM mcr.microsoft.com/dotnet/aspnet:10.0
# Tools the security lab (/security.html) runs so that runtime sensors have real
# attacker behaviour to see: downloaders, netcat, socat, nmap and ssh. The app
# itself does not need them.
RUN apt-get update \
 && apt-get install -y --no-install-recommends curl wget netcat-openbsd socat nmap openssh-client \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV ASPNETCORE_HTTP_PORTS=8080 \
    DOTNET_CLI_TELEMETRY_OPTOUT=1
COPY --from=build /app ./
EXPOSE 8080
# Non-root "app" user that the official image ships (uid 1654).
USER 1654
ENTRYPOINT ["dotnet", "KomutaTestApp.dll"]
