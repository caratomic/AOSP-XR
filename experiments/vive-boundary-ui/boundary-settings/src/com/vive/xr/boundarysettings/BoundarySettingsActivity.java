package com.vive.xr.boundarysettings;

import android.app.ActionBar;
import android.app.Activity;
import android.content.ContentResolver;
import android.content.Intent;
import android.database.ContentObserver;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.MenuItem;
import android.view.View;
import android.view.ViewGroup;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

/**
 * Native shipping-parity Android XR Boundary settings screen for VIVE XR Elite.
 *
 * Handles android.settings.GUARDIAN_SETTINGS (Quick Settings Boundary long-press)
 * and injects into Android XR Settings via com.android.settings.action.IA_SETTINGS.
 */
public final class BoundarySettingsActivity extends Activity {

    private static final String ACTION_TOGGLE_GUARDIAN_SETUP =
            "ix.moohan.sysui.TOGGLE_GUARDIAN_SETUP";
    private static final String EXTRA_ACTION = "action";
    private static final String EXTRA_ONLY_IF_BOUNDARY_ENFORCED = "onlyIfBoundaryEnforced";

    private static final String ACTION_TOGGLE_RING_SIZE = "1";
    private static final String ACTION_HEIGHT_ONLY = "2";
    private static final String ACTION_POSITION_ONLY = "3";

    private static final String SYS_GUARDIAN_RADIUS = "guardian_radius";
    private static final String SEC_RADIUS_AVAILABLE = "guardian_toggle_radius_available";
    private static final String SEC_POSITION_AVAILABLE = "guardian_position_setup_available";
    private static final String SEC_CONSENT_GRANTED = "guardian_consent_granted";
    private static final String SEC_FLOOR_SETUP_MODE = "guardian_floor_height_setup_mode";

    private static final class ActionRow {
        final View row;
        final TextView title;
        final TextView summary;

        ActionRow(View row, TextView title, TextView summary) {
            this.row = row;
            this.title = title;
            this.summary = summary;
        }
    }

    private Switch radiusSwitch;
    private TextView radiusSummaryView;
    private View radiusRow;
    private View moveRow;
    private TextView moveTitleView;
    private TextView moveSummaryView;
    private TextView statusView;
    private boolean updatingUi = false;

    private final ContentObserver settingsObserver =
            new ContentObserver(new Handler(Looper.getMainLooper())) {
                @Override
                public void onChange(boolean selfChange) {
                    refreshState();
                }
            };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        ActionBar actionBar = getActionBar();
        if (actionBar != null) {
            actionBar.setTitle(R.string.boundary_title);
            actionBar.setDisplayHomeAsUpEnabled(true);
        }
        setContentView(buildContentView());
    }

    @Override
    protected void onStart() {
        super.onStart();
        ContentResolver cr = getContentResolver();
        cr.registerContentObserver(
                Settings.System.getUriFor(SYS_GUARDIAN_RADIUS), false, settingsObserver);
        cr.registerContentObserver(
                Settings.Secure.getUriFor(SEC_RADIUS_AVAILABLE), false, settingsObserver);
        cr.registerContentObserver(
                Settings.Secure.getUriFor(SEC_POSITION_AVAILABLE), false, settingsObserver);
        cr.registerContentObserver(
                Settings.Secure.getUriFor(SEC_CONSENT_GRANTED), false, settingsObserver);
        cr.registerContentObserver(
                Settings.Secure.getUriFor(SEC_FLOOR_SETUP_MODE), false, settingsObserver);
        refreshState();
    }

    @Override
    protected void onStop() {
        super.onStop();
        getContentResolver().unregisterContentObserver(settingsObserver);
    }

    @Override
    public boolean onOptionsItemSelected(MenuItem item) {
        if (item.getItemId() == android.R.id.home) {
            finish();
            return true;
        }
        return super.onOptionsItemSelected(item);
    }

    private View buildContentView() {
        ScrollView scroll = new ScrollView(this);
        scroll.setFillViewport(true);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int padH = dp(24);
        int padV = dp(16);
        root.setPadding(padH, padV, padH, dp(32));

        // Category: Boundary
        root.addView(makeCategoryHeader(getString(R.string.category_boundary)));

        LinearLayout boundaryCard = makeCardContainer();
        radiusRow = buildRadiusRow();
        boundaryCard.addView(radiusRow);
        boundaryCard.addView(makeDivider());
        ActionRow moveAction = buildActionRow(
                getString(R.string.move_title),
                getString(R.string.move_summary),
                v -> sendGuardianBroadcast(ACTION_POSITION_ONLY, false));
        moveRow = moveAction.row;
        moveTitleView = moveAction.title;
        moveSummaryView = moveAction.summary;
        boundaryCard.addView(moveRow);
        root.addView(boundaryCard);

        // Category: Floor level
        root.addView(makeCategoryHeader(getString(R.string.category_floor)));
        LinearLayout floorCard = makeCardContainer();
        floorCard.addView(buildActionRow(
                getString(R.string.floor_title),
                getString(R.string.floor_summary),
                v -> sendGuardianBroadcast(ACTION_HEIGHT_ONLY, false)).row);
        root.addView(floorCard);

        // Category: Setup / OOBE
        root.addView(makeCategoryHeader(getString(R.string.category_oobe)));
        LinearLayout oobeCard = makeCardContainer();
        oobeCard.addView(buildActionRow(
                getString(R.string.reset_title),
                getString(R.string.reset_summary),
                v -> resetBoundaryOobe()).row);
        root.addView(oobeCard);

        // Live state readout footer
        statusView = new TextView(this);
        statusView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13);
        statusView.setAlpha(0.72f);
        LinearLayout.LayoutParams statusLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        statusLp.topMargin = dp(20);
        statusView.setLayoutParams(statusLp);
        root.addView(statusView);

        scroll.addView(root);
        return scroll;
    }

    private View buildRadiusRow() {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(20), dp(16), dp(20), dp(16));
        row.setMinimumHeight(dp(72));
        applySelectableBackground(row);

        LinearLayout textCol = new LinearLayout(this);
        textCol.setOrientation(LinearLayout.VERTICAL);
        LinearLayout.LayoutParams textLp = new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.0f);
        textLp.setMarginEnd(dp(16));
        textCol.setLayoutParams(textLp);

        TextView title = new TextView(this);
        title.setText(R.string.size_title);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        textCol.addView(title);

        radiusSummaryView = new TextView(this);
        radiusSummaryView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        radiusSummaryView.setAlpha(0.78f);
        radiusSummaryView.setPadding(0, dp(4), 0, 0);
        textCol.addView(radiusSummaryView);

        radiusSwitch = new Switch(this);
        radiusSwitch.setOnCheckedChangeListener((buttonView, isChecked) -> {
            if (updatingUi) return;
            applyRadiusChoice(isChecked);
        });

        row.addView(textCol);
        row.addView(radiusSwitch);
        row.setOnClickListener(v -> {
            if (radiusSwitch.isEnabled()) {
                radiusSwitch.toggle();
            }
        });
        return row;
    }

    private ActionRow buildActionRow(
            String titleText, String summaryText, View.OnClickListener click) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.VERTICAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(20), dp(16), dp(20), dp(16));
        row.setMinimumHeight(dp(72));
        applySelectableBackground(row);

        TextView title = new TextView(this);
        title.setText(titleText);
        title.setTextSize(TypedValue.COMPLEX_UNIT_SP, 17);
        title.setTypeface(Typeface.DEFAULT_BOLD);
        row.addView(title);

        TextView summary = new TextView(this);
        summary.setText(summaryText);
        summary.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        summary.setAlpha(0.78f);
        summary.setPadding(0, dp(4), 0, 0);
        row.addView(summary);

        row.setOnClickListener(click);
        return new ActionRow(row, title, summary);
    }

    private TextView makeCategoryHeader(String text) {
        TextView header = new TextView(this);
        header.setText(text);
        header.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14);
        header.setTypeface(Typeface.DEFAULT_BOLD);
        header.setAlpha(0.75f);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(16);
        lp.bottomMargin = dp(8);
        lp.setMarginStart(dp(6));
        header.setLayoutParams(lp);
        return header;
    }

    private LinearLayout makeCardContainer() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        GradientDrawable bg = new GradientDrawable();
        bg.setCornerRadius(dp(16));
        bg.setColor(0x18888888);
        card.setBackground(bg);
        card.setClipToOutline(true);
        return card;
    }

    private View makeDivider() {
        View divider = new View(this);
        divider.setBackgroundColor(0x22888888);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, Math.max(1, dp(1)));
        lp.setMarginStart(dp(20));
        lp.setMarginEnd(dp(20));
        divider.setLayoutParams(lp);
        return divider;
    }

    private void applySelectableBackground(View v) {
        TypedValue outValue = new TypedValue();
        if (getTheme().resolveAttribute(
                android.R.attr.selectableItemBackground, outValue, true)) {
            v.setBackgroundResource(outValue.resourceId);
        }
    }

    private void refreshState() {
        ContentResolver cr = getContentResolver();
        int radius = Settings.System.getInt(cr, SYS_GUARDIAN_RADIUS, 0);
        boolean radiusAvailable = Settings.Secure.getInt(cr, SEC_RADIUS_AVAILABLE, 0) != 0;
        boolean positionAvailable = Settings.Secure.getInt(cr, SEC_POSITION_AVAILABLE, 0) != 0;
        int consent = Settings.Secure.getInt(cr, SEC_CONSENT_GRANTED, 0);
        int floorMode = Settings.Secure.getInt(cr, SEC_FLOOR_SETUP_MODE, 0);

        updatingUi = true;
        try {
            radiusSwitch.setChecked(radius != 0);
            radiusSwitch.setEnabled(radiusAvailable);
            radiusRow.setEnabled(radiusAvailable);
            radiusRow.setAlpha(radiusAvailable ? 1.0f : 0.45f);
            if (!radiusAvailable) {
                radiusSummaryView.setText(R.string.size_unavailable);
            } else {
                radiusSummaryView.setText(
                        radius != 0 ? R.string.size_summary_large : R.string.size_summary_small);
            }

            moveRow.setEnabled(positionAvailable);
            moveRow.setClickable(positionAvailable);
            moveRow.setAlpha(positionAvailable ? 1.0f : 0.45f);
            moveTitleView.setEnabled(positionAvailable);
            moveSummaryView.setText(
                    positionAvailable ? R.string.move_summary : R.string.move_unavailable);

            statusView.setText(getString(R.string.status_prefix)
                    + ": size=" + (radius != 0 ? "Large (2.0 m)" : "Small (1.5 m)")
                    + " | consent=" + consent
                    + " | floor_mode=" + floorMode
                    + " | move_ready=" + (positionAvailable ? "yes" : "no"));
        } finally {
            updatingUi = false;
        }
    }

    private void applyRadiusChoice(boolean large) {
        try {
            boolean ok = Settings.System.putInt(
                    getContentResolver(), SYS_GUARDIAN_RADIUS, large ? 1 : 0);
            if (!ok) {
                Toast.makeText(this, R.string.write_error_toast, Toast.LENGTH_SHORT).show();
                refreshState();
                return;
            }
            Toast.makeText(
                    this,
                    large ? R.string.size_toast_large : R.string.size_toast_small,
                    Toast.LENGTH_SHORT).show();
            sendGuardianBroadcast(ACTION_TOGGLE_RING_SIZE, true);
        } catch (SecurityException e) {
            Toast.makeText(this, R.string.write_error_toast, Toast.LENGTH_SHORT).show();
        }
        refreshState();
    }

    private void sendGuardianBroadcast(String actionIndex, boolean onlyIfEnforced) {
        Intent intent = new Intent(ACTION_TOGGLE_GUARDIAN_SETUP);
        intent.setPackage("com.android.systemui");
        intent.putExtra(EXTRA_ACTION, actionIndex);
        if (onlyIfEnforced) {
            intent.putExtra(EXTRA_ONLY_IF_BOUNDARY_ENFORCED, true);
        }
        sendBroadcast(intent);
    }

    private void resetBoundaryOobe() {
        try {
            ContentResolver cr = getContentResolver();
            boolean ok1 = Settings.Secure.putInt(cr, SEC_CONSENT_GRANTED, 0);
            boolean ok2 = Settings.Secure.putInt(cr, SEC_FLOOR_SETUP_MODE, 0);
            if (ok1 && ok2) {
                Toast.makeText(this, R.string.reset_toast, Toast.LENGTH_LONG).show();
            } else {
                Toast.makeText(this, R.string.write_error_toast, Toast.LENGTH_SHORT).show();
            }
        } catch (SecurityException e) {
            Toast.makeText(this, R.string.write_error_toast, Toast.LENGTH_SHORT).show();
        }
        refreshState();
    }

    private int dp(int value) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, value, getResources().getDisplayMetrics()));
    }
}
