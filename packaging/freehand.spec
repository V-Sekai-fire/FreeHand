%global debug_package %{nil}
%global __brp_mangle_shebangs %{nil}
%global __brp_python_bytecompile %{nil}
%define _build_id_links none

Name:           freehand
Version:        %{version}
Release:        1%{?dist}
Summary:        FreeHand agent harness
License:        MIT
URL:            https://github.com/V-Sekai-fire/FreeHand
AutoReqProv:    no

%description
An agent harness that leaves the decisions to the model. Bundles a
self-contained Python 3.12 interpreter and its dependencies under /opt/freehand.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a %{stage}/. %{buildroot}/

%files
/opt/freehand
/usr/bin/freehand

%changelog
* Mon Dec 08 2026 V-Sekai-fire <fire@users.noreply.github.com> - %{version}-1
- Self-contained build: bundle Python 3.12 so the Anthropic provider works on any host
