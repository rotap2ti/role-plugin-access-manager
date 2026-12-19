<?php
/**
 * Plugin Name:       Gerenciador de Funções e Acesso a Plugins
 * Description:       Crie, edite e exclua funções de usuário e defina quais plugins cada função pode acessar.
 * Version:           1.0.0
 * Requires at least: 5.8
 * Requires PHP:      7.4
 * Author:            Rota Paralela
 * Author URI:        https://rotaparalela.com.br
 * Plugin URI:        https://github.com/rotap2ti/
 * License:           GPL-2.0-or-later
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

final class RPAM {

	const OPTION     = 'rpam_plugin_access';
	const CAP        = 'rpam_manage';
	const PAGE       = 'rpam-manager';
	const CORE_ROLES = [ 'administrator', 'editor', 'author', 'contributor', 'subscriber' ];

	/* ------------------------------------------------------------------
	 * Inicialização
	 * ---------------------------------------------------------------- */

	public static function init() {
		add_action( 'init', [ __CLASS__, 'ensure_cap' ] );
		add_action( 'admin_menu', [ __CLASS__, 'register_menu' ] );

		add_action( 'admin_post_rpam_save_role', [ __CLASS__, 'handle_save_role' ] );
		add_action( 'admin_post_rpam_delete_role', [ __CLASS__, 'handle_delete_role' ] );
		add_action( 'admin_post_rpam_save_access', [ __CLASS__, 'handle_save_access' ] );

		// Aplicação das restrições de acesso a plugins.
		add_action( 'admin_menu', [ __CLASS__, 'restrict_menus' ], 99999 );
		add_filter( 'all_plugins', [ __CLASS__, 'filter_plugins_list' ] );
		add_action( 'admin_init', [ __CLASS__, 'block_plugin_requests' ] );
	}

	public static function activate() {
		$role = get_role( 'administrator' );
		if ( $role ) {
			$role->add_cap( self::CAP );
		}
	}

	public static function uninstall() {
		delete_option( self::OPTION );
		$role = get_role( 'administrator' );
		if ( $role ) {
			$role->remove_cap( self::CAP );
		}
	}

	public static function ensure_cap() {
		$role = get_role( 'administrator' );
		if ( $role && ! $role->has_cap( self::CAP ) ) {
			$role->add_cap( self::CAP );
		}
	}

	public static function register_menu() {
		add_users_page(
			'Funções e Acessos',
			'Funções e Acessos',
			self::CAP,
			self::PAGE,
			[ __CLASS__, 'render_page' ]
		);
	}

	/* ------------------------------------------------------------------
	 * Helpers
	 * ---------------------------------------------------------------- */

	private static function url( $args = [] ) {
		return add_query_arg( array_merge( [ 'page' => self::PAGE ], $args ), admin_url( 'users.php' ) );
	}

	private static function go( $args = [] ) {
		wp_safe_redirect( self::url( $args ) );
		exit;
	}

	private static function guard( $nonce_action ) {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( 'Você não tem permissão para fazer isso.', 'Acesso negado', [ 'response' => 403 ] );
		}
		check_admin_referer( $nonce_action );
	}

	private static function is_hidden_cap( $cap ) {
		return self::CAP === $cap || (bool) preg_match( '/^level_\d+$/', (string) $cap );
	}

	/** Todas as permissões conhecidas (união de todas as funções), exceto as ocultas. */
	private static function known_caps() {
		static $caps = null;
		if ( null !== $caps ) {
			return $caps;
		}
		$list = [];
		foreach ( wp_roles()->roles as $role ) {
			foreach ( (array) $role['capabilities'] as $cap => $grant ) {
				$cap = (string) $cap;
				if ( ! self::is_hidden_cap( $cap ) ) {
					$list[ $cap ] = true;
				}
			}
		}
		$caps = array_map( 'strval', array_keys( $list ) );
		sort( $caps );
		return $caps;
	}

	private static function role_caps( $role_data ) {
		return array_map( 'strval', array_keys( array_filter( (array) $role_data['capabilities'] ) ) );
	}

	/* ------------------------------------------------------------------
	 * Telas
	 * ---------------------------------------------------------------- */

	public static function render_page() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( 'Você não tem permissão para acessar esta página.', 'Acesso negado', [ 'response' => 403 ] );
		}

		$tab    = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'roles';
		$action = isset( $_GET['action'] ) ? sanitize_key( wp_unslash( $_GET['action'] ) ) : '';

		echo '<div class="wrap rpam-wrap">';
		self::styles();
		echo '<h1 class="wp-heading-inline">Funções e Acessos</h1>';
		if ( 'roles' === $tab && '' === $action ) {
			printf(
				' <a href="%s" class="page-title-action">Adicionar nova função</a>',
				esc_url( self::url( [ 'action' => 'new' ] ) )
			);
		}
		echo '<hr class="wp-header-end">';

		self::notices();

		echo '<nav class="nav-tab-wrapper">';
		printf(
			'<a href="%s" class="nav-tab %s">Funções</a>',
			esc_url( self::url( [ 'tab' => 'roles' ] ) ),
			'roles' === $tab ? 'nav-tab-active' : ''
		);
		printf(
			'<a href="%s" class="nav-tab %s">Acesso a plugins</a>',
			esc_url( self::url( [ 'tab' => 'plugins' ] ) ),
			'plugins' === $tab ? 'nav-tab-active' : ''
		);
		echo '</nav><br>';

		if ( 'plugins' === $tab ) {
			self::view_access();
		} elseif ( 'new' === $action || 'edit' === $action ) {
			self::view_role_form( $action );
		} elseif ( 'delete' === $action ) {
			self::view_delete();
		} else {
			self::view_roles();
		}

		self::scripts();
		echo '</div>';
	}

	private static function notices() {
		$msgs = [
			'created'      => 'Função criada com sucesso.',
			'updated'      => 'Função atualizada com sucesso.',
			'deleted'      => 'Função excluída. Os usuários foram movidos para a função escolhida.',
			'access_saved' => 'Regras de acesso a plugins salvas.',
		];
		$errs = [
			'name'      => 'Informe um nome para a função.',
			'slug'      => 'Identificador inválido ou vazio. Use letras minúsculas, números e underscore.',
			'exists'    => 'Já existe uma função com esse identificador.',
			'protected' => 'Esta função é protegida e não pode ser alterada ou excluída.',
			'missing'   => 'Função não encontrada.',
			'target'    => 'Escolha uma função de destino válida.',
		];

		if ( isset( $_GET['rpam_msg'] ) ) {
			$k = sanitize_key( wp_unslash( $_GET['rpam_msg'] ) );
			if ( isset( $msgs[ $k ] ) ) {
				printf( '<div class="notice notice-success is-dismissible"><p>%s</p></div>', esc_html( $msgs[ $k ] ) );
			}
		}
		if ( isset( $_GET['rpam_err'] ) ) {
			$k = sanitize_key( wp_unslash( $_GET['rpam_err'] ) );
			if ( isset( $errs[ $k ] ) ) {
				printf( '<div class="notice notice-error is-dismissible"><p>%s</p></div>', esc_html( $errs[ $k ] ) );
			}
		}
	}

	private static function view_roles() {
		$roles  = wp_roles()->roles;
		$counts = count_users();
		$by     = isset( $counts['avail_roles'] ) ? $counts['avail_roles'] : [];

		echo '<table class="widefat striped"><thead><tr>';
		echo '<th>Nome</th><th>Identificador</th><th>Usuários</th><th>Permissões</th><th>Tipo</th><th>Ações</th>';
		echo '</tr></thead><tbody>';

		foreach ( $roles as $slug => $data ) {
			$slug    = (string) $slug;
			$is_core = in_array( $slug, self::CORE_ROLES, true );
			$n_users = isset( $by[ $slug ] ) ? (int) $by[ $slug ] : 0;
			$n_caps  = count( array_filter( (array) $data['capabilities'] ) );

			if ( 'administrator' === $slug ) {
				$actions = '<em>Protegida</em>';
			} else {
				$actions = sprintf(
					'<a href="%s">Editar</a>',
					esc_url( self::url( [ 'action' => 'edit', 'role' => $slug ] ) )
				);
				if ( ! $is_core ) {
					$actions .= sprintf(
						' | <a href="%s" style="color:#b32d2e">Excluir</a>',
						esc_url( self::url( [ 'action' => 'delete', 'role' => $slug ] ) )
					);
				}
			}

			printf(
				'<tr><td><strong>%1$s</strong></td><td><code>%2$s</code></td><td><a href="%3$s">%4$d</a></td><td>%5$d</td><td>%6$s</td><td>%7$s</td></tr>',
				esc_html( translate_user_role( $data['name'] ) ),
				esc_html( $slug ),
				esc_url( admin_url( 'users.php?role=' . $slug ) ),
				$n_users,
				$n_caps,
				$is_core ? 'Nativa' : 'Personalizada',
				$actions // phpcs:ignore WordPress.Security.EscapeOutput -- montado acima com esc_url.
			);
		}
		echo '</tbody></table>';
	}

	private static function view_role_form( $action ) {
		$edit = ( 'edit' === $action );
		$slug = '';
		$name = '';
		$sel  = [];

		if ( $edit ) {
			$slug = isset( $_GET['role'] ) ? sanitize_key( wp_unslash( $_GET['role'] ) ) : '';
			$all  = wp_roles()->roles;
			if ( '' === $slug || ! isset( $all[ $slug ] ) ) {
				echo '<div class="notice notice-error"><p>Função não encontrada.</p></div>';
				return;
			}
			if ( 'administrator' === $slug ) {
				echo '<div class="notice notice-warning"><p>A função Administrador é protegida e não pode ser alterada aqui.</p></div>';
				return;
			}
			$name = $all[ $slug ]['name'];
			$sel  = self::role_caps( $all[ $slug ] );
		}

		echo '<h2>' . ( $edit ? 'Editar função' : 'Nova função' ) . '</h2>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="rpam_save_role">';
		echo '<input type="hidden" name="rpam_mode" value="' . ( $edit ? 'edit' : 'new' ) . '">';
		wp_nonce_field( 'rpam_save_role' );

		echo '<table class="form-table" role="presentation">';
		printf(
			'<tr><th><label for="rpam-name">Nome da função</label></th><td><input type="text" id="rpam-name" name="rpam_name" class="regular-text" value="%s" required></td></tr>',
			esc_attr( $name )
		);

		if ( $edit ) {
			printf(
				'<tr><th>Identificador</th><td><code>%1$s</code><input type="hidden" name="rpam_slug" value="%1$s"></td></tr>',
				esc_attr( $slug )
			);
		} else {
			echo '<tr><th><label for="rpam-slug">Identificador</label></th><td><input type="text" id="rpam-slug" name="rpam_slug" class="regular-text" placeholder="ex.: gerente_loja">';
			echo '<p class="description">Letras minúsculas, números e underscore. Não pode ser alterado depois. Em branco = gerado a partir do nome.</p></td></tr>';

			echo '<tr><th><label for="rpam-clone">Copiar permissões de</label></th><td><select id="rpam-clone"><option value="">— nenhuma —</option>';
			foreach ( wp_roles()->roles as $s => $d ) {
				printf(
					'<option value="%1$s" data-caps="%2$s">%3$s</option>',
					esc_attr( $s ),
					esc_attr( wp_json_encode( self::role_caps( $d ) ) ),
					esc_html( translate_user_role( $d['name'] ) )
				);
			}
			echo '</select></td></tr>';
		}

		echo '<tr><th>Permissões</th><td>';
		echo '<input type="search" id="rpam-cap-filter" class="regular-text" placeholder="Filtrar permissões…"> ';
		echo '<a href="#" data-rpam-toggle="all" data-target="#rpam-caps">Marcar todas</a> | ';
		echo '<a href="#" data-rpam-toggle="none" data-target="#rpam-caps">Desmarcar todas</a>';
		echo '<div id="rpam-caps" class="rpam-caps">';
		foreach ( self::known_caps() as $cap ) {
			printf(
				'<label><input type="checkbox" name="rpam_caps[]" value="%1$s" %2$s> <code>%1$s</code></label>',
				esc_attr( $cap ),
				checked( in_array( $cap, $sel, true ), true, false )
			);
		}
		echo '</div></td></tr>';

		echo '<tr><th><label for="rpam-extra">Permissões adicionais</label></th><td>';
		echo '<textarea id="rpam-extra" name="rpam_extra_caps" rows="3" class="large-text code" placeholder="uma_permissao_nova, outra_permissao"></textarea>';
		echo '<p class="description">Para criar permissões customizadas novas (separe por vírgula ou linha).</p></td></tr>';
		echo '</table>';

		submit_button( $edit ? 'Salvar alterações' : 'Criar função' );
		printf( ' <a href="%s">Cancelar</a>', esc_url( self::url() ) );
		echo '</form>';
	}

	private static function view_delete() {
		$slug  = isset( $_GET['role'] ) ? sanitize_key( wp_unslash( $_GET['role'] ) ) : '';
		$roles = wp_roles()->roles;

		if ( '' === $slug || ! isset( $roles[ $slug ] ) ) {
			echo '<div class="notice notice-error"><p>Função não encontrada.</p></div>';
			return;
		}
		if ( in_array( $slug, self::CORE_ROLES, true ) ) {
			echo '<div class="notice notice-warning"><p>Funções nativas do WordPress não podem ser excluídas.</p></div>';
			return;
		}

		$user_counts = count_users();
		$users       = isset( $user_counts['avail_roles'][ $slug ] ) ? (int) $user_counts['avail_roles'][ $slug ] : 0;

		echo '<h2>Excluir função “' . esc_html( $roles[ $slug ]['name'] ) . '”</h2>';
		echo '<p>Esta ação é permanente. ';
		echo $users
			? 'Existem <strong>' . (int) $users . '</strong> usuário(s) com esta função; a função escolhida será adicionada a eles.'
			: 'Nenhum usuário utiliza esta função.';
		echo '</p>';
		if ( get_option( 'default_role' ) === $slug ) {
			echo '<p><em>Esta é a função padrão para novos usuários; a padrão será trocada para a função de destino.</em></p>';
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="rpam_delete_role">';
		printf( '<input type="hidden" name="rpam_role" value="%s">', esc_attr( $slug ) );
		wp_nonce_field( 'rpam_delete_role' );

		echo '<p><label>Mover usuários para: <select name="rpam_target">';
		foreach ( $roles as $s => $d ) {
			if ( $s === $slug ) {
				continue;
			}
			printf(
				'<option value="%1$s" %2$s>%3$s</option>',
				esc_attr( $s ),
				selected( 'subscriber', $s, false ),
				esc_html( translate_user_role( $d['name'] ) )
			);
		}
		echo '</select></label></p>';

		submit_button( 'Excluir função', 'delete' );
		printf( ' <a href="%s">Cancelar</a>', esc_url( self::url() ) );
		echo '</form>';
	}

	private static function view_access() {
		$cfg     = get_option( self::OPTION, [] );
		$plugins = get_plugins();
		unset( $plugins[ plugin_basename( __FILE__ ) ] );

		echo '<p>Defina, por função, quais plugins ficam acessíveis (lista de plugins, menus do admin e ações como ativar/desativar). ';
		echo 'Funções <strong>sem</strong> a restrição marcada continuam com o acesso padrão. Administradores nunca são restringidos.</p>';

		if ( empty( $plugins ) ) {
			echo '<p>Nenhum outro plugin instalado.</p>';
			return;
		}

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="rpam_save_access">';
		wp_nonce_field( 'rpam_save_access' );

		foreach ( wp_roles()->roles as $slug => $data ) {
			$slug = (string) $slug;
			if ( 'administrator' === $slug ) {
				continue;
			}
			$row      = isset( $cfg[ $slug ] ) ? $cfg[ $slug ] : [];
			$restrict = ! empty( $row['restrict'] );
			$selected = isset( $row['plugins'] ) ? (array) $row['plugins'] : [];
			$box_id   = 'rpam-plugins-' . sanitize_html_class( $slug );

			printf(
				'<details class="rpam-card"%1$s><summary><strong>%2$s</strong> <code>%3$s</code> <span class="rpam-badge">%4$s</span></summary><div class="rpam-card-body">',
				$restrict ? ' open' : '',
				esc_html( translate_user_role( $data['name'] ) ),
				esc_html( $slug ),
				$restrict ? esc_html( count( $selected ) . ' plugin(s) liberado(s)' ) : 'sem restrição'
			);

			printf(
				'<label><input type="checkbox" name="rpam[%1$s][restrict]" value="1" %2$s> <strong>Restringir plugins desta função</strong> (somente os marcados abaixo ficam acessíveis)</label>',
				esc_attr( $slug ),
				checked( $restrict, true, false )
			);

			printf(
				'<p><a href="#" data-rpam-toggle="all" data-target="#%1$s">Marcar todos</a> | <a href="#" data-rpam-toggle="none" data-target="#%1$s">Desmarcar todos</a></p>',
				esc_attr( $box_id )
			);

			printf( '<div id="%s" class="rpam-caps">', esc_attr( $box_id ) );
			foreach ( $plugins as $file => $p ) {
				printf(
					'<label><input type="checkbox" name="rpam[%1$s][plugins][]" value="%2$s" %3$s> %4$s <small>v%5$s%6$s</small></label>',
					esc_attr( $slug ),
					esc_attr( $file ),
					checked( in_array( $file, $selected, true ), true, false ),
					esc_html( $p['Name'] ),
					esc_html( $p['Version'] ),
					is_plugin_active( $file ) ? ' · ativo' : ''
				);
			}
			echo '</div></div></details>';
		}

		submit_button( 'Salvar regras de acesso' );
		echo '</form>';
	}

	/* ------------------------------------------------------------------
	 * Handlers (admin-post)
	 * ---------------------------------------------------------------- */

	public static function handle_save_role() {
		self::guard( 'rpam_save_role' );

		$edit = isset( $_POST['rpam_mode'] ) && 'edit' === $_POST['rpam_mode'];
		$name = isset( $_POST['rpam_name'] ) ? sanitize_text_field( wp_unslash( $_POST['rpam_name'] ) ) : '';
		$raw  = isset( $_POST['rpam_slug'] ) ? wp_unslash( $_POST['rpam_slug'] ) : '';
		$slug = sanitize_key( str_replace( '-', '_', (string) $raw ) );

		// Permissões marcadas (somente valores conhecidos) + adicionais digitadas.
		$known    = self::known_caps();
		$posted   = ( isset( $_POST['rpam_caps'] ) && is_array( $_POST['rpam_caps'] ) )
			? array_map( 'sanitize_text_field', wp_unslash( $_POST['rpam_caps'] ) )
			: [];
		$selected = array_values( array_intersect( $posted, $known ) );

		$extra_raw = isset( $_POST['rpam_extra_caps'] ) ? sanitize_textarea_field( wp_unslash( $_POST['rpam_extra_caps'] ) ) : '';
		foreach ( preg_split( '/[\s,;]+/', $extra_raw, -1, PREG_SPLIT_NO_EMPTY ) as $cap ) {
			if ( preg_match( '/^[A-Za-z0-9_\-:.]+$/', $cap ) && ! self::is_hidden_cap( $cap ) ) {
				$selected[] = $cap;
			}
		}
		$selected = array_values( array_unique( $selected ) );

		if ( $edit ) {
			if ( 'administrator' === $slug ) {
				self::go( [ 'rpam_err' => 'protected' ] );
			}
			$role = get_role( $slug );
			if ( ! $role ) {
				self::go( [ 'rpam_err' => 'missing' ] );
			}
			if ( '' === $name ) {
				self::go( [ 'rpam_err' => 'name', 'action' => 'edit', 'role' => $slug ] );
			}

			// Renomeia.
			$wp_roles                         = wp_roles();
			$wp_roles->roles[ $slug ]['name'] = $name;
			$wp_roles->role_names[ $slug ]    = $name;
			update_option( $wp_roles->role_key, $wp_roles->roles );

			// Sincroniza permissões.
			foreach ( $known as $cap ) {
				$has = ! empty( $role->capabilities[ $cap ] );
				if ( in_array( $cap, $selected, true ) ) {
					if ( ! $has ) {
						$role->add_cap( $cap );
					}
				} elseif ( array_key_exists( $cap, $role->capabilities ) ) {
					$role->remove_cap( $cap );
				}
			}
			foreach ( array_diff( $selected, $known ) as $cap ) {
				$role->add_cap( $cap );
			}

			self::go( [ 'rpam_msg' => 'updated' ] );
		}

		// Nova função.
		if ( '' === $name ) {
			self::go( [ 'rpam_err' => 'name', 'action' => 'new' ] );
		}
		if ( '' === $slug ) {
			$slug = sanitize_key( str_replace( '-', '_', sanitize_title( $name ) ) );
		}
		if ( '' === $slug ) {
			self::go( [ 'rpam_err' => 'slug', 'action' => 'new' ] );
		}
		if ( get_role( $slug ) || in_array( $slug, self::CORE_ROLES, true ) ) {
			self::go( [ 'rpam_err' => 'exists', 'action' => 'new' ] );
		}

		add_role( $slug, $name, array_fill_keys( $selected, true ) );
		self::go( [ 'rpam_msg' => 'created' ] );
	}

	public static function handle_delete_role() {
		self::guard( 'rpam_delete_role' );

		$slug   = isset( $_POST['rpam_role'] ) ? sanitize_key( wp_unslash( $_POST['rpam_role'] ) ) : '';
		$target = isset( $_POST['rpam_target'] ) ? sanitize_key( wp_unslash( $_POST['rpam_target'] ) ) : '';

		if ( '' === $slug || ! get_role( $slug ) ) {
			self::go( [ 'rpam_err' => 'missing' ] );
		}
		if ( in_array( $slug, self::CORE_ROLES, true ) ) {
			self::go( [ 'rpam_err' => 'protected' ] );
		}
		if ( '' === $target || $target === $slug || ! get_role( $target ) ) {
			self::go( [ 'rpam_err' => 'target', 'action' => 'delete', 'role' => $slug ] );
		}

		// Move os usuários antes de remover a função.
		// Repeatedly fetch the first page: removing the role changes the result
		// set, so offset pagination could otherwise skip users.
		do {
			$ids = get_users( [ 'role' => $slug, 'fields' => 'ID', 'number' => 200 ] );
			foreach ( $ids as $id ) {
				$user = new WP_User( (int) $id );
				$user->remove_role( $slug );
				if ( ! in_array( $target, $user->roles, true ) ) {
					$user->add_role( $target );
				}
			}
		} while ( ! empty( $ids ) );

		if ( get_option( 'default_role' ) === $slug ) {
			update_option( 'default_role', $target );
		}

		remove_role( $slug );

		$cfg = get_option( self::OPTION, [] );
		if ( isset( $cfg[ $slug ] ) ) {
			unset( $cfg[ $slug ] );
			update_option( self::OPTION, $cfg, false );
		}

		self::go( [ 'rpam_msg' => 'deleted' ] );
	}

	public static function handle_save_access() {
		self::guard( 'rpam_save_access' );

		$posted = ( isset( $_POST['rpam'] ) && is_array( $_POST['rpam'] ) ) ? wp_unslash( $_POST['rpam'] ) : [];
		$valid  = array_keys( get_plugins() );
		$new    = [];

		foreach ( array_keys( wp_roles()->roles ) as $slug ) {
			$slug = (string) $slug;
			if ( 'administrator' === $slug ) {
				continue;
			}
			$row   = ( isset( $posted[ $slug ] ) && is_array( $posted[ $slug ] ) ) ? $posted[ $slug ] : [];
			$plugs = ( isset( $row['plugins'] ) && is_array( $row['plugins'] ) )
				? array_map( 'sanitize_text_field', $row['plugins'] )
				: [];
			$plugs = array_values( array_intersect( $plugs, $valid ) );

			$restrict = ! empty( $row['restrict'] );
			if ( $restrict || ! empty( $plugs ) ) {
				$new[ $slug ] = [
					'restrict' => $restrict,
					'plugins'  => $plugs,
				];
			}
		}

		update_option( self::OPTION, $new, false );
		self::go( [ 'tab' => 'plugins', 'rpam_msg' => 'access_saved' ] );
	}

	/* ------------------------------------------------------------------
	 * Aplicação das restrições
	 * ---------------------------------------------------------------- */

	/**
	 * null  => usuário sem restrição.
	 * array => lista de arquivos de plugin (ex.: "akismet/akismet.php") liberados.
	 */
	private static function restriction() {
		static $cache = false;
		if ( false !== $cache ) {
			return $cache;
		}

		$user = wp_get_current_user();
		if ( ! $user || ! $user->exists() ) {
			return $cache = null;
		}
		if ( is_super_admin( $user->ID ) || in_array( 'administrator', (array) $user->roles, true ) || empty( $user->roles ) ) {
			return $cache = null;
		}

		$cfg = get_option( self::OPTION, [] );
		if ( ! is_array( $cfg ) ) {
			$cfg = [];
		}
		$allowed = [];
		foreach ( $user->roles as $role ) {
			// Se qualquer função do usuário não é restrita, ele não é restrito.
			$row = isset( $cfg[ $role ] ) && is_array( $cfg[ $role ] ) ? $cfg[ $role ] : [];
			if ( empty( $row['restrict'] ) ) {
				return $cache = null;
			}
			$plugins = isset( $row['plugins'] ) && is_array( $row['plugins'] ) ? $row['plugins'] : [];
			$allowed = array_merge( $allowed, array_filter( $plugins, 'is_string' ) );
		}

		return $cache = array_values( array_unique( $allowed ) );
	}

	/** "pasta/arquivo.php" => "pasta" ; "hello.php" => "hello.php". */
	private static function token_from_plugin_file( $plugin_file ) {
		$dir = dirname( $plugin_file );
		return ( '.' === $dir ) ? $plugin_file : $dir;
	}

	/** Caminho absoluto dentro de wp-content/plugins => token do plugin (ou null). */
	private static function token_from_path( $path ) {
		$path = wp_normalize_path( $path );
		$base = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) );
		if ( 0 !== strpos( $path, $base ) ) {
			return null;
		}
		$rel   = substr( $path, strlen( $base ) );
		$parts = explode( '/', $rel );
		return count( $parts ) > 1 ? $parts[0] : $rel;
	}

	private static function token_allowed( $token, $allowed_files ) {
		foreach ( $allowed_files as $file ) {
			if ( self::token_from_plugin_file( $file ) === $token ) {
				return true;
			}
		}
		return false;
	}

	/** Arquivos candidatos de onde um callback foi definido. */
	private static function callback_files( $cb ) {
		$files = [];
		try {
			if ( $cb instanceof Closure ) {
				$files[] = ( new ReflectionFunction( $cb ) )->getFileName();
			} elseif ( is_string( $cb ) && false !== strpos( $cb, '::' ) ) {
				list( $class, $method ) = explode( '::', $cb, 2 );
				$files[]                = ( new ReflectionClass( $class ) )->getFileName();
				$files[]                = ( new ReflectionMethod( $class, $method ) )->getFileName();
			} elseif ( is_string( $cb ) ) {
				$files[] = ( new ReflectionFunction( $cb ) )->getFileName();
			} elseif ( is_array( $cb ) && 2 === count( $cb ) ) {
				$class   = is_object( $cb[0] ) ? get_class( $cb[0] ) : $cb[0];
				$files[] = ( new ReflectionClass( $class ) )->getFileName();
				$files[] = ( new ReflectionMethod( $cb[0], $cb[1] ) )->getFileName();
			} elseif ( is_object( $cb ) && method_exists( $cb, '__invoke' ) ) {
				$files[] = ( new ReflectionClass( $cb ) )->getFileName();
			}
		} catch ( \Throwable $e ) {
			return [];
		}
		return array_filter( $files );
	}

	/** Nome do hook que o WP usa para a página de menu (espelha get_plugin_page_hookname). */
	private static function menu_hook_name( $slug, $parent ) {
		global $admin_page_hooks, $_wp_real_parent_file;

		if ( $parent && isset( $_wp_real_parent_file[ $parent ] ) ) {
			$parent = $_wp_real_parent_file[ $parent ];
		}

		$type = 'admin';
		if ( '' === $parent || 'admin.php' === $parent || isset( $admin_page_hooks[ $slug ] ) ) {
			if ( isset( $admin_page_hooks[ $slug ] ) ) {
				$type = 'toplevel';
			} elseif ( isset( $admin_page_hooks[ $parent ] ) ) {
				$type = $admin_page_hooks[ $parent ];
			}
		} elseif ( isset( $admin_page_hooks[ $parent ] ) ) {
			$type = $admin_page_hooks[ $parent ];
		}

		return $type . '_page_' . preg_replace( '!\.php!', '', $slug );
	}

	/** Descobre qual plugin é dono de um item de menu. */
	private static function owner_token( $slug, $parent ) {
		global $wp_filter;

		// 1) O slug é um arquivo dentro da pasta de plugins.
		$clean = strtok( (string) $slug, '?' );
		if ( $clean && false === strpos( $clean, '..' ) && '.php' === substr( $clean, -4 ) && file_exists( WP_PLUGIN_DIR . '/' . $clean ) ) {
			$t = self::token_from_path( WP_PLUGIN_DIR . '/' . $clean );
			if ( $t ) {
				return $t;
			}
		}

		// 2) Pelo callback registrado para renderizar a página.
		$hook = self::menu_hook_name( (string) $slug, (string) $parent );
		if ( empty( $wp_filter[ $hook ] ) || empty( $wp_filter[ $hook ]->callbacks ) ) {
			return null;
		}
		foreach ( $wp_filter[ $hook ]->callbacks as $group ) {
			foreach ( $group as $cb ) {
				foreach ( self::callback_files( $cb['function'] ) as $file ) {
					$t = self::token_from_path( $file );
					if ( $t ) {
						return $t;
					}
				}
			}
		}
		return null;
	}

	/** Bloqueia menus/páginas de plugins não liberados (capability "do_not_allow"). */
	public static function restrict_menus() {
		$allowed = self::restriction();
		if ( null === $allowed ) {
			return;
		}

		global $menu, $submenu;
		$self = self::token_from_path( __FILE__ );
		$deny = static function ( $token ) use ( $allowed, $self ) {
			return $token && $token !== $self && ! self::token_allowed( $token, $allowed );
		};

		if ( is_array( $submenu ) ) {
			foreach ( $submenu as $parent => $items ) {
				foreach ( $items as $k => $item ) {
					if ( isset( $item[2] ) && $deny( self::owner_token( $item[2], (string) $parent ) ) ) {
						$submenu[ $parent ][ $k ][1] = 'do_not_allow';
					}
				}
			}
		}

		if ( is_array( $menu ) ) {
			foreach ( $menu as $k => $item ) {
				if ( ! isset( $item[2] ) ) {
					continue;
				}
				$slug    = $item[2];
				$blocked = $deny( self::owner_token( $slug, '' ) );

				// Menu principal cujos submenus foram todos bloqueados.
				if ( ! $blocked && ! empty( $submenu[ $slug ] ) ) {
					$all = true;
					foreach ( $submenu[ $slug ] as $sub ) {
						if ( ! isset( $sub[1] ) || 'do_not_allow' !== $sub[1] ) {
							$all = false;
							break;
						}
					}
					$blocked = $all;
				}

				if ( $blocked ) {
					$menu[ $k ][1] = 'do_not_allow';
				}
			}
		}

		// A checagem explícita também cobre acesso direto a páginas encontradas
		// nos menus, mesmo quando o visitante não usa o link exibido na tela.
		$page = isset( $_GET['page'] ) ? sanitize_text_field( wp_unslash( $_GET['page'] ) ) : '';
		if ( '' !== $page ) {
			$items = [];
			if ( is_array( $menu ) ) {
				foreach ( $menu as $item ) {
					if ( isset( $item[2] ) ) {
						$items[] = [ $item[2], '' ];
					}
				}
			}
			if ( is_array( $submenu ) ) {
				foreach ( $submenu as $parent => $children ) {
					foreach ( $children as $item ) {
						if ( isset( $item[2] ) ) {
							$items[] = [ $item[2], (string) $parent ];
						}
					}
				}
			}
			foreach ( $items as $item ) {
				if ( $page === strtok( (string) $item[0], '?' ) && $deny( self::owner_token( $item[0], $item[1] ) ) ) {
					wp_die( 'Você não tem acesso a este plugin.', 'Acesso negado', [ 'response' => 403 ] );
				}
			}
		}
	}

	/** Esconde plugins não liberados na tela Plugins. */
	public static function filter_plugins_list( $plugins ) {
		global $pagenow;
		if ( ! is_admin() || 'plugins.php' !== $pagenow ) {
			return $plugins;
		}
		$allowed = self::restriction();
		if ( null === $allowed ) {
			return $plugins;
		}
		return array_intersect_key( $plugins, array_flip( $allowed ) );
	}

	/** Impede ações diretas via URL/AJAX em plugins não liberados. */
	public static function block_plugin_requests() {
		$allowed = self::restriction();
		if ( null === $allowed ) {
			return;
		}

		global $pagenow;
		if ( ! in_array( $pagenow, [ 'plugins.php', 'plugin-editor.php', 'update.php', 'admin-ajax.php' ], true ) ) {
			return;
		}
		if ( 'admin-ajax.php' === $pagenow ) {
			$ajax = isset( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';
			if ( ! in_array( $ajax, [ 'update-plugin', 'delete-plugin' ], true ) ) {
				return;
			}
		}

		$targets = [];
		foreach ( [ 'plugin', 'checked' ] as $key ) {
			if ( ! empty( $_REQUEST[ $key ] ) ) {
				foreach ( (array) $_REQUEST[ $key ] as $value ) {
					if ( is_string( $value ) ) {
						$targets[] = wp_unslash( $value );
					}
				}
			}
		}
		foreach ( $targets as $file ) {
			if ( ! in_array( $file, $allowed, true ) ) {
				wp_die( 'Você não tem acesso a este plugin.', 'Acesso negado', [ 'response' => 403 ] );
			}
		}

		// Editor de plugins: o arquivo editado precisa pertencer a um plugin liberado.
		if ( 'plugin-editor.php' === $pagenow && ! empty( $_REQUEST['file'] ) && is_string( $_REQUEST['file'] ) ) {
			$file  = ltrim( wp_unslash( $_REQUEST['file'] ), '/' );
			$parts = explode( '/', $file );
			$token = count( $parts ) > 1 ? $parts[0] : $file;
			if ( ! self::token_allowed( $token, $allowed ) ) {
				wp_die( 'Você não tem acesso a este plugin.', 'Acesso negado', [ 'response' => 403 ] );
			}
		}
	}

	/* ------------------------------------------------------------------
	 * Assets inline
	 * ---------------------------------------------------------------- */

	private static function styles() {
		echo '<style>
			.rpam-caps{columns:3 260px;column-gap:24px;max-height:420px;overflow:auto;border:1px solid #c3c4c7;background:#fff;padding:12px;margin-top:8px}
			.rpam-caps label{display:block;break-inside:avoid;margin:0 0 6px}
			.rpam-caps code{background:none;padding:0}
			.rpam-card{background:#fff;border:1px solid #c3c4c7;margin:0 0 10px}
			.rpam-card summary{cursor:pointer;padding:12px 14px}
			.rpam-card-body{padding:0 14px 14px;border-top:1px solid #f0f0f1}
			.rpam-badge{margin-left:8px;padding:2px 8px;border-radius:10px;background:#f0f0f1;font-size:12px}
		</style>';
	}

	private static function scripts() {
		echo '<script>';
		echo <<<'JS'
(function(){
	var f = document.getElementById('rpam-cap-filter');
	if (f) {
		f.addEventListener('input', function(){
			var q = f.value.toLowerCase();
			document.querySelectorAll('#rpam-caps label').forEach(function(l){
				l.style.display = l.textContent.toLowerCase().indexOf(q) > -1 ? '' : 'none';
			});
		});
	}

	var clone = document.getElementById('rpam-clone');
	if (clone) {
		clone.addEventListener('change', function(){
			var caps = clone.options[clone.selectedIndex].getAttribute('data-caps');
			if (!caps) { return; }
			caps = JSON.parse(caps);
			document.querySelectorAll('#rpam-caps input[type=checkbox]').forEach(function(c){
				c.checked = caps.indexOf(c.value) > -1;
			});
		});
	}

	var name = document.getElementById('rpam-name'), slug = document.getElementById('rpam-slug');
	if (name && slug) {
		var touched = false;
		slug.addEventListener('input', function(){ touched = true; });
		name.addEventListener('input', function(){
			if (touched) { return; }
			slug.value = name.value.normalize('NFD').replace(/[\u0300-\u036f]/g, '')
				.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '');
		});
	}

	document.querySelectorAll('[data-rpam-toggle]').forEach(function(a){
		a.addEventListener('click', function(e){
			e.preventDefault();
			var on = a.getAttribute('data-rpam-toggle') === 'all';
			document.querySelectorAll(a.getAttribute('data-target') + ' input[type=checkbox]').forEach(function(c){
				c.checked = on;
			});
		});
	});
})();
JS;
		echo '</script>';
	}
}

RPAM::init();
register_activation_hook( __FILE__, [ 'RPAM', 'activate' ] );
register_uninstall_hook( __FILE__, [ 'RPAM', 'uninstall' ] );
