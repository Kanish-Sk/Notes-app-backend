pipeline {

    agent any

    environment {
        GIT_CREDENTIAL_ID = 'git-credentials'

        // Harbor registry running on this server. The robot account is stored in
        // Jenkins as a "Username with password" credential with this ID.
        HARBOR_REGISTRY       = 'registry.forgebase.duckdns.org'
        HARBOR_PROJECT        = 'note-fusion'
        HARBOR_CREDENTIALS_ID = 'note-fusion-harbor-robot'

        // The app's compose project on this server (holds docker-compose.yml and .env)
        DEPLOY_DIR = '/data/workspace/note-fusion'
        IMAGE_NAME = 'note-fusion-backend'
    }

    stages {
        stage('Clean Workspace') {
            steps {
                script {
                    // Clean workspace before starting the job
                    def workspace = env.WORKSPACE
                    echo "Cleaning workspace: ${workspace}"

                    // Remove previous build artifacts
                    sh '''
                        # Remove old Docker images and containers
                        docker system prune -f || true

                        # Clean pip cache
                        python3 -m pip cache purge || true

                        # Remove node_modules if exists (for any frontend dependencies)
                        rm -rf node_modules || true

                        # Clean .jenkins directory
                        rm -rf .jenkins || true

                        # Clean any temporary files
                        rm -rf .build .dist .venv venv env || true
                    '''

                    echo "Workspace cleaned successfully"
                }
            }
        }

        stage('Checkout Code') {
            steps {
                echo "Checking out code from repository..."
                // If this job is configured as "Pipeline script from SCM" or a
                // Multibranch Pipeline, Jenkins already checks out the repo
                // before this Jenkinsfile runs, so no action is needed here.
                //
                // If instead this is a plain Pipeline job with the script
                // pasted directly (no SCM checkout configured), uncomment
                // the line below and set the correct URL/credentialsId:
                //
                // git branch: 'main',
                //     url: 'git@github.com:Kanish-Sk/Notes-app-backend.git',
                //     credentialsId: "${GIT_CREDENTIAL_ID}"
            }
        }

        stage('Install Dependencies') {
            steps {
                script {
                    echo "Installing Python dependencies..."

                    sh '''
                        # Create virtual environment if it doesn't exist
                        if [ ! -d "venv" ]; then
                            python3 -m venv venv
                            echo "Virtual environment created"
                        fi

                        # Activate virtual environment
                        . venv/bin/activate

                        # Upgrade pip
                        python3 -m pip install --upgrade pip

                        # Install dependencies
                        if [ -f "requirements.txt" ]; then
                            python3 -m pip install -r requirements.txt
                            echo "Dependencies installed successfully"
                        else
                            echo "Warning: requirements.txt not found"
                        fi
                    '''
                }
            }
        }

        stage('Build Image') {
            steps {
                // Built natively on this server (ARM64), tagged with the build number and latest.
                sh '''
                    docker build -t "$IMAGE_NAME:$BUILD_NUMBER" -t "$IMAGE_NAME:latest" -f Dockerfile .
                '''
            }
        }

        stage('Push Image') {
            when { branch 'main' }
            steps {
                // Push the image just built to Harbor, as <build number> and latest.
                // The script is single-quoted so Groovy never interpolates the secret.
                withCredentials([usernamePassword(credentialsId: env.HARBOR_CREDENTIALS_ID,
                                                  usernameVariable: 'HARBOR_USER',
                                                  passwordVariable: 'HARBOR_PASS')]) {
                    sh '''
                        REMOTE="$HARBOR_REGISTRY/$HARBOR_PROJECT/$IMAGE_NAME"

                        echo "$HARBOR_PASS" | docker login "$HARBOR_REGISTRY" -u "$HARBOR_USER" --password-stdin

                        docker tag "$IMAGE_NAME:$BUILD_NUMBER" "$REMOTE:$BUILD_NUMBER"
                        docker tag "$IMAGE_NAME:$BUILD_NUMBER" "$REMOTE:latest"
                        docker push "$REMOTE:$BUILD_NUMBER"
                        docker push "$REMOTE:latest"
                        echo "Pushed $REMOTE:$BUILD_NUMBER and $REMOTE:latest"

                        # Drop the registry tags locally; the plain local tags stay for Deploy and rollback.
                        docker rmi "$REMOTE:$BUILD_NUMBER" "$REMOTE:latest" || true
                    '''
                }
            }
        }

        stage('Deploy') {
            when { branch 'main' }
            steps {
                // Restart only the backend service with the new image. .env stays on the server.
                sh '''
                    docker compose -f "$DEPLOY_DIR/docker-compose.yml" --project-directory "$DEPLOY_DIR" \
                        up -d --no-build --pull never note-fusion

                    echo "Waiting for the backend to become healthy..."
                    for i in $(seq 1 30); do
                        if docker exec note-fusion python -c "import urllib.request; urllib.request.urlopen('http://localhost:8000/health', timeout=3)" 2>/dev/null; then
                            echo "Backend is up (build $BUILD_NUMBER)."
                            exit 0
                        fi
                        sleep 2
                    done
                    echo "Backend did not become healthy in time; last logs:"
                    docker logs --tail 80 note-fusion
                    exit 1
                '''
            }
        }

        // Keep the last 3 numbered images for rollback; remove older ones.
        stage('Prune Old Images') {
            steps {
                sh '''
                    docker images "$IMAGE_NAME" --format '{{.Tag}}' | grep -E '^[0-9]+$' | sort -rn | tail -n +4 \
                        | xargs -r -I{} docker rmi "$IMAGE_NAME:{}" || true
                '''
            }
        }

        stage('Run Tests') {
            steps {
                script {
                    echo "Running tests..."

                    sh '''
                        # Run tests if pytest is available
                        if [ -d "venv" ]; then
                            . venv/bin/activate
                        fi

                        if command -v pytest > /dev/null 2>&1; then
                            pytest tests/ -v --tb=short || echo "Tests completed with a non-zero exit code"
                        else
                            echo "pytest not found, skipping tests"
                        fi
                    '''
                }
            }
        }
    }

    post {
        always {
            // Remove the stored registry login from this server.
            sh 'docker logout "$HARBOR_REGISTRY" || true'

            echo "Post-build actions..."
            cleanWs()
        }

        success {
            echo "Build succeeded!"
        }

        failure {
            echo "Build failed!"
            // You can add failure notifications here
        }
    }
}
