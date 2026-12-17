#!/bin/sh
# Provision the NEXLAB training domain on first start, then run the DC in the foreground.
set -eu
REALM=NEXLAB.LOCAL
DOMAIN=NEXLAB
ADMIN_PW='Nexlab-Admin-2026!'
PRIV=/var/lib/samba/private

if [ ! -f "$PRIV/sam.ldb" ]; then
    echo "nexlab-dc: provisioning $REALM (first start)"
    rm -f /etc/samba/smb.conf
    # A rootless container may not write security.* extended attributes, so the
    # NT ACLs are stored in a tdb database instead (xattr_tdb).
    samba-tool domain provision --realm="$REALM" --domain="$DOMAIN" --server-role=dc \
        --dns-backend=SAMBA_INTERNAL --adminpass="$ADMIN_PW" --host-name=dc \
        --option="dns forwarder = 127.0.0.1" \
        --option="vfs objects = dfs_samba4 acl_xattr xattr_tdb" \
        --option="ldap server require strong auth = no"
    cp "$PRIV/krb5.conf" /etc/krb5.conf

    # Training weaknesses (documented in the lab description).
    samba-tool domain passwordsettings set --complexity=off --min-pwd-length=4 \
        --history-length=0 --min-pwd-age=0 --max-pwd-age=0
    samba-tool user create j.doe 'Welcome1' --given-name=John --surname=Doe
    samba-tool user create a.smith 'Summer2026' --given-name=Alice --surname=Smith
    samba-tool user create helpdesk 'Helpdesk123' --description='Helpdesk account - password Helpdesk123'
    samba-tool user create svc_sql 'Password1' --description='SQL service account'
    samba-tool spn add MSSQLSvc/sql01.nexlab.local:1433 svc_sql
    samba-tool user create b.nopreauth 'Football1' --given-name=Bob --surname=Nopreauth
    # userAccountControl NORMAL_ACCOUNT (512) + DONT_REQ_PREAUTH (4194304)
    dn=$(ldbsearch -H "$PRIV/sam.ldb" '(sAMAccountName=b.nopreauth)' dn | sed -n 's/^dn: //p')
    printf 'dn: %s\nchangetype: modify\nreplace: userAccountControl\nuserAccountControl: 4194816\n' "$dn" \
        | ldbmodify -H "$PRIV/sam.ldb"
    samba-tool group addmembers "Domain Admins" helpdesk
    samba-tool group add "IT Staff"
    samba-tool group addmembers "IT Staff" j.doe,a.smith
    echo "nexlab-dc: provisioning complete"
else
    cp "$PRIV/krb5.conf" /etc/krb5.conf
fi
exec samba --foreground --no-process-group --debug-stdout
