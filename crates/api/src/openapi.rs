//! Especificación OpenAPI de los endpoints existentes.

use utoipa::{
    Modify, OpenApi,
    openapi::security::{HttpAuthScheme, HttpBuilder, SecurityScheme},
};

use crate::routes::{
    admin_bookings, admin_catalog, admin_finance, attachments, auth, break_glass, directory,
    manage, me, onboarding, privacy, public, system, webhooks,
};

struct Bearer;

impl Modify for Bearer {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        openapi
            .components
            .get_or_insert_default()
            .add_security_scheme(
                "bearer",
                SecurityScheme::Http(
                    HttpBuilder::new()
                        .scheme(HttpAuthScheme::Bearer)
                        .bearer_format("JWT")
                        .build(),
                ),
            );
    }
}

#[derive(OpenApi)]
#[openapi(
    paths(
        auth::register,
        auth::login,
        auth::logout,
        auth::refresh,
        auth::step_up,
        auth::mfa_challenge,
        auth::totp_enroll,
        auth::totp_verify,
        auth::passkey_register_start,
        auth::passkey_register_finish,
        auth::passkey_login_start,
        auth::passkey_login_finish,
        break_glass::platform_create,
        break_glass::platform_revoke,
        break_glass::owner_create,
        break_glass::owner_revoke,
        directory::search,
        directory::tenant,
        onboarding::create_tenant,
        onboarding::get_profile,
        onboarding::put_profile,
        onboarding::accept_dpa,
        onboarding::put_integration,
        onboarding::verify_integration,
        onboarding::publish_checklist,
        onboarding::publish,
        onboarding::list_members,
        onboarding::add_member,
        onboarding::update_member,
        public::availability,
        public::create_booking,
        admin_bookings::list,
        admin_bookings::detail,
        admin_bookings::approve,
        admin_bookings::reject,
        admin_bookings::check_in,
        admin_bookings::complete,
        admin_bookings::reschedule,
        admin_bookings::sensitive_notes,
        admin_bookings::pending_requests,
        admin_bookings::approve_request,
        admin_bookings::reject_request,
        admin_bookings::no_show,
        admin_bookings::cancel_by_tenant,
        admin_finance::payments,
        admin_finance::refunds,
        admin_finance::mark_processed,
        manage::view,
        manage::cancel,
        manage::request_reschedule,
        manage::withdraw_reschedule,
        manage::refund,
        manage::payment,
        me::bookings,
        me::claim,
        me::cancel,
        me::request_reschedule,
        me::withdraw_reschedule,
        me::refund,
        me::payment,
        webhooks::mock,
        webhooks::mercadopago,
        system::live,
        system::ready,
        attachments::presign,
        attachments::confirm,
        attachments::list,
        attachments::download,
        privacy::consents,
        privacy::revoke,
        privacy::my_requests,
        privacy::create_request,
        privacy::my_export,
        privacy::tenant_requests,
        privacy::tenant_create_request,
        privacy::tenant_update_request,
        privacy::tenant_execute,
        privacy::tenant_export,
        privacy::retention,
        privacy::set_retention,
        privacy::customers,
        privacy::export_customers,
        privacy::incidents,
        privacy::create_incident,
        privacy::processors,
        privacy::create_processor,
        admin_catalog::resources::list,
        admin_catalog::resources::create,
        admin_catalog::resources::update,
        admin_catalog::resources::delete,
        admin_catalog::services::list,
        admin_catalog::services::create,
        admin_catalog::services::update,
        admin_catalog::services::delete,
        admin_catalog::addons::list,
        admin_catalog::addons::create,
        admin_catalog::addons::update,
        admin_catalog::addons::delete,
        admin_catalog::requirements::list,
        admin_catalog::requirements::create,
        admin_catalog::requirements::update,
        admin_catalog::requirements::delete,
        admin_catalog::rules::list,
        admin_catalog::rules::create,
        admin_catalog::rules::update,
        admin_catalog::rules::delete,
        admin_catalog::blackouts::list,
        admin_catalog::blackouts::create,
        admin_catalog::blackouts::update,
        admin_catalog::blackouts::delete,
    ),
    components(schemas(auth::ChallengeResponse)),
    modifiers(&Bearer)
)]
pub struct ApiDoc;
